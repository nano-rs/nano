// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState, type RefObject } from 'react';
import { Link } from 'react-router-dom';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Cloud,
  Database,
  Plus,
  Route as RouteIcon,
  Search as SearchIcon,
} from 'lucide-react';
import {
  CloudPullSetup,
  summarizePullTarget,
  type CloudPullSetupResult,
  type PullProviderId,
} from '@/components/cloud-pull/CloudPullSetup';
import type { SourceConfigPairing } from '@/components/add-data/source-config-pairing';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { Input } from '@/components/ui/input';
import { MetaRow } from '@/components/ui/page-header';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';
import type { RoutingRule } from '@/lib/api';
import { CLOUD_PULL_PATH, isPullConfigType } from '@/lib/cloud-pull';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import { cn } from '@/lib/utils';
import {
  FieldHint,
  PULL_PROVIDER_OPTIONS,
  PUSH_TRANSPORT_OPTIONS,
  SOURCE_ICON_FOR_TYPE,
  SOURCE_TYPE_LABEL,
  formatEventsCount,
  isTokenPushProtocol,
  type SourceConfigWithEvents,
  type WizardPushProtocol,
} from './add-feed-types';

export interface AddFeedTransportStageProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  sourceName: string;
  transport: 'push' | 'pull';
  setTransport: (v: 'push' | 'pull') => void;
  protocol: WizardPushProtocol;
  setProtocol: (v: WizardPushProtocol) => void;
  otlpSignal: string;
  setOtlpSignal: (v: string) => void;
  sourceConfigs: SourceConfigWithEvents[];
  loadingConfigs: boolean;
  sourceConfigId: string;
  setSourceConfigId: (v: string) => void;
  otherTargets: RoutingRule[];
  onUseTarget: (target: string) => void;
  feedId: string;
  defaultPullName: string;
  isLibrarySource?: boolean;
  canCreatePull: boolean;
  onCreatedPullSource: (result: CloudPullSetupResult) => void;
  onPulledSamples: (samples: string[]) => void;
  pairingFor: (config: SourceConfigWithEvents) => SourceConfigPairing;
  choicesLocked: boolean;
  prepareError: string | null;
  onSkipPrepare?: () => void;
}

export function AddFeedTransportStage({
  headingRef,
  sourceName,
  transport,
  setTransport,
  protocol,
  setProtocol,
  otlpSignal,
  setOtlpSignal,
  sourceConfigs,
  loadingConfigs,
  sourceConfigId,
  setSourceConfigId,
  otherTargets,
  onUseTarget,
  feedId,
  defaultPullName,
  isLibrarySource,
  canCreatePull,
  onCreatedPullSource,
  onPulledSamples,
  pairingFor,
  choicesLocked,
  prepareError,
  onSkipPrepare,
}: AddFeedTransportStageProps) {
  const [selectedPullProvider, setSelectedPullProvider] = useState<string | null>(null);
  const [showListenerConfigs, setShowListenerConfigs] = useState(false);
  const [addingInlinePull, setAddingInlinePull] = useState(false);
  const [pulledSamplesCount, setPulledSamplesCount] = useState(0);

  const pullConfigs = useMemo(
    () => sourceConfigs.filter((c) => isPullConfigType(c.config_type)),
    [sourceConfigs],
  );
  const listenerConfigs = useMemo(
    () => sourceConfigs.filter((c) => !isPullConfigType(c.config_type)),
    [sourceConfigs],
  );
  const selectedConfig = sourceConfigs.find((c) => c.id === sourceConfigId);
  const activePullProvider =
    selectedPullProvider ??
    (selectedConfig && isPullConfigType(selectedConfig.config_type) ? selectedConfig.config_type : null);
  const matchingPullConfigs = useMemo(
    () => (activePullProvider ? pullConfigs.filter((c) => c.config_type === activePullProvider) : pullConfigs),
    [activePullProvider, pullConfigs],
  );
  const selectedProviderMeta = PULL_PROVIDER_OPTIONS.find((p) => p.id === activePullProvider) ?? null;

  const handleSelectPullProvider = (providerId: string) => {
    if (choicesLocked) return;
    setTransport('pull');
    setSelectedPullProvider(providerId);
    setShowListenerConfigs(false);
    setAddingInlinePull(false);
    const matches = pullConfigs.filter((c) => c.config_type === providerId);
    if (matches.length === 1 && pairingFor(matches[0]).usable) {
      setSourceConfigId(matches[0].id);
    } else if (!matches.some((c) => c.id === sourceConfigId)) {
      setSourceConfigId('');
    }
  };

  return (
    <section
      className="w-full px-4 sm:px-6 lg:px-8 pt-5 pb-8"
      data-testid="wizard-step-transport"
    >
      <div className="text-[11.5px] font-mono text-muted-foreground mb-1">
        {sourceName || feedId || 'Source'}
        {feedId ? ` (${feedId})` : ''}
      </div>
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground focus:outline-none"
      >
        How will you send it?
      </h1>
      <p className="mt-1 mb-5 text-[13px] text-muted-foreground">
        Push logs over HTTPS, Syslog, or Vector, or pull directly from cloud storage and queues.
      </p>

      <div className="space-y-4">
        {choicesLocked && (
          <div
            className="rounded-md border border-border bg-card px-4 py-2.5 text-[12px] text-muted-foreground leading-relaxed"
            data-testid="transport-locked"
          >
            This source is already saved with this way of sending data, so it can&apos;t change here. Press Continue to
            go on. To change it later, edit the source on its Log Sources page.
          </div>
        )}

        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] gap-5 items-start">
          <div className="rounded-md border border-border bg-card p-5 space-y-2.5">
            <SectionLabel as="h2">Push to nano</SectionLabel>
          <RadioGroup
            disabled={choicesLocked}
            value={transport === 'push' ? protocol : ''}
            onValueChange={(next) => {
              if (choicesLocked) return;
              setTransport('push');
              setSelectedPullProvider(null);
              setSourceConfigId('');
              setAddingInlinePull(false);
              setProtocol(next as WizardPushProtocol);
            }}
            aria-label="Push transport"
          >
            {(isHostedHttpsOnlyIngest()
              ? PUSH_TRANSPORT_OPTIONS.filter((o) => isTokenPushProtocol(o.id))
              : PUSH_TRANSPORT_OPTIONS
            ).map((option) => (
              <label
                key={option.id}
                className={cn(
                  'flex items-center gap-3 rounded-md border px-3.5 py-2.5 text-[12.5px] cursor-pointer transition-colors',
                  transport === 'push' && protocol === option.id
                    ? 'border-primary bg-primary/[0.04]'
                    : 'border-border bg-background hover:bg-muted/30',
                )}
                data-testid={`transport-${option.id}`}
              >
                <RadioGroupItem value={option.id} aria-label={option.label} />
                <span>
                  <span className="block font-medium text-foreground">{option.label}</span>
                  <FieldHint className="mt-0.5">{option.description}</FieldHint>
                </span>
              </label>
            ))}
          </RadioGroup>

          {transport === 'push' && protocol === 'otlp_http' && (
            <RadioGroup
              value={otlpSignal}
              onValueChange={setOtlpSignal}
              aria-label="OTLP signal"
              className="mt-3 flex gap-4 pl-1"
            >
              {['log', 'metric', 'trace'].map((signal) => (
                <label key={signal} className="flex items-center gap-2 text-[12px] cursor-pointer">
                  <RadioGroupItem value={signal} />
                  {signal === 'log' ? 'Logs' : signal === 'metric' ? 'Metrics' : 'Traces'}
                </label>
              ))}
            </RadioGroup>
          )}
          </div>

          <div className="rounded-md border border-border bg-card p-5 space-y-3" data-testid="transport-pull">
            <div className="flex items-center justify-between gap-2">
              <div>
                <SectionLabel as="h2">Cloud &amp; queue pull</SectionLabel>
                <FieldHint className="mt-0.5">
                  Nano pulls directly from your cloud buckets, queues, subscriptions, or Kafka topics.
                </FieldHint>
              </div>
              <Link to={CLOUD_PULL_PATH} className="text-[11.5px] text-primary hover:underline shrink-0">
                Manage pull sources →
              </Link>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 2xl:grid-cols-3 gap-2.5" role="radiogroup" aria-label="Cloud pull transport">
            {PULL_PROVIDER_OPTIONS.map((provider) => {
              const count = pullConfigs.filter((c) => c.config_type === provider.id).length;
              const activeCategory = transport === 'pull' && activePullProvider === provider.id && !showListenerConfigs;
              const concreteSelectedBelow =
                activeCategory &&
                matchingPullConfigs.length > 0 &&
                !addingInlinePull &&
                Boolean(selectedConfig && selectedConfig.config_type === provider.id);
              const Icon = provider.icon === 'database' ? Database : Cloud;
              return (
                <button
                  key={provider.id}
                  type="button"
                  role="radio"
                  aria-checked={activeCategory}
                  disabled={choicesLocked && !activeCategory}
                  onClick={() => handleSelectPullProvider(provider.id)}
                  data-testid={`transport-pull-${provider.id}`}
                  className={cn(
                    'flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-left transition-colors',
                    concreteSelectedBelow
                      ? 'border-foreground/30 bg-muted/50'
                      : activeCategory
                        ? 'border-primary bg-primary/[0.06]'
                        : 'border-border bg-background hover:bg-muted/40',
                    choicesLocked && !activeCategory && 'opacity-50 cursor-not-allowed',
                  )}
                >
                  <Icon
                    className={cn(
                      'w-4 h-4 mt-0.5 shrink-0',
                      concreteSelectedBelow
                        ? 'text-foreground'
                        : activeCategory
                          ? 'text-primary'
                          : 'text-muted-foreground',
                    )}
                    strokeWidth={1.5}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="text-[12.5px] font-medium text-foreground truncate">{provider.label}</span>
                      <span
                        className={cn(
                          'font-mono text-[10.5px] shrink-0',
                          count > 0 ? 'text-success' : 'text-muted-foreground',
                        )}
                      >
                        {count > 0 ? `${count} ready` : 'Set up'}
                      </span>
                    </div>
                    <div className="text-[11px] text-muted-foreground leading-snug mt-0.5">
                      {provider.description}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {transport === 'pull' && !showListenerConfigs && (
            <div className="pt-1 space-y-2.5">
              {loadingConfigs ? (
                <div className="rounded-md border border-border bg-card/40 p-3 text-[11.5px] text-muted-foreground">
                  Loading pull sources…
                </div>
              ) : matchingPullConfigs.length === 0 ? (
                <div className="space-y-2" data-testid="pull-empty-state">
                  {canCreatePull && activePullProvider && !choicesLocked ? (
                    <CloudPullSetup
                      initialProvider={activePullProvider as PullProviderId}
                      lockProvider
                      compact
                      defaultName={defaultPullName}
                      defaultSourceType={feedId || undefined}
                      onSamplesPulled={(samples) => {
                        setPulledSamplesCount(samples.length);
                        onPulledSamples(samples);
                      }}
                      onComplete={(result) => {
                        setAddingInlinePull(false);
                        if (result.samples.length > 0) setPulledSamplesCount(result.samples.length);
                        onCreatedPullSource(result);
                      }}
                    />
                  ) : (
                    <div className="rounded-md border border-dashed border-border bg-card/40 p-3 text-[11.5px] text-muted-foreground">
                      No {selectedProviderMeta ? `${selectedProviderMeta.label} ` : ''}pull sources configured yet.{' '}
                      <Link to={CLOUD_PULL_PATH} className="text-primary hover:underline">
                        Add one under <Term nested id="cloud-pull">Cloud pull</Term>
                      </Link>
                      , then come back to attach this source.
                    </div>
                  )}
                </div>
              ) : (
                <div
                  className="rounded-md border border-border bg-muted/20 p-3 space-y-2.5"
                  data-testid="pull-provider-panel"
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <SectionLabel as="div">
                      {selectedProviderMeta?.label ?? 'Cloud pull'}:{' '}
                      {matchingPullConfigs.length === 1 ? 'Configured pull source' : 'Pick a pull source'}
                    </SectionLabel>
                    {canCreatePull && activePullProvider && !choicesLocked && !addingInlinePull && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-6 gap-1 px-2 text-[10.5px]"
                        onClick={() => setAddingInlinePull(true)}
                        data-testid="add-inline-pull-source"
                      >
                        <Plus className="w-3 h-3" strokeWidth={1.5} />
                        Add another
                      </Button>
                    )}
                  </div>

                  {!addingInlinePull && (
                    <PullSourceDropdown
                      key={activePullProvider ?? 'pull'}
                      providerLabel={selectedProviderMeta?.label ?? 'Cloud pull'}
                      configs={matchingPullConfigs}
                      selectedId={sourceConfigId}
                      onSelect={(id) => {
                        if (!choicesLocked) {
                          setSourceConfigId(id);
                          setAddingInlinePull(false);
                        }
                      }}
                      pairingFor={pairingFor}
                      choicesLocked={choicesLocked}
                      canCreatePull={canCreatePull}
                      onAddNew={() => setAddingInlinePull(true)}
                    />
                  )}

                  {!addingInlinePull && pulledSamplesCount > 0 && (
                    <div className="rounded-md border border-success/35 bg-success/[0.06] px-3 py-1.5 text-[11px] text-success">
                      {pulledSamplesCount} live sample{pulledSamplesCount === 1 ? '' : 's'} loaded from test pull.
                      Click{' '}
                      <span className="font-medium">
                        {isLibrarySource ? 'Continue to sample & parse' : 'Continue to pull & auto-parse'}
                      </span>{' '}
                      below.
                    </div>
                  )}

                  {canCreatePull && activePullProvider && !choicesLocked && addingInlinePull && (
                    <CloudPullSetup
                      initialProvider={activePullProvider as PullProviderId}
                      lockProvider
                      compact
                      defaultName={defaultPullName}
                      defaultSourceType={feedId || undefined}
                      onCancel={() => setAddingInlinePull(false)}
                      onSamplesPulled={(samples) => {
                        setPulledSamplesCount(samples.length);
                        onPulledSamples(samples);
                      }}
                      onComplete={(result) => {
                        setAddingInlinePull(false);
                        if (result.samples.length > 0) setPulledSamplesCount(result.samples.length);
                        onCreatedPullSource(result);
                      }}
                    />
                  )}
                </div>
              )}
            </div>
          )}

          {listenerConfigs.length > 0 && (
            <Collapsible
              open={
                showListenerConfigs ||
                (transport === 'pull' && !!selectedConfig && !isPullConfigType(selectedConfig.config_type))
              }
              onOpenChange={(open) => {
                setShowListenerConfigs(open);
                if (open && !choicesLocked) {
                  setTransport('pull');
                  setSelectedPullProvider(null);
                }
              }}
            >
              <CollapsibleTrigger
                type="button"
                data-testid="toggle-listener-configs"
                className="flex items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground pt-1"
              >
                <ChevronRight
                  className={cn(
                    'w-3 h-3 transition-transform',
                    (showListenerConfigs ||
                      (transport === 'pull' && !!selectedConfig && !isPullConfigType(selectedConfig.config_type))) &&
                      'rotate-90',
                  )}
                  strokeWidth={1.5}
                />
                <span>
                  Advanced: route on an existing push listener ({listenerConfigs.map((c) => c.name).join(', ')})
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="pt-2">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {listenerConfigs.map((c) => {
                    const pairing = pairingFor(c);
                    return (
                      <SourceConfigCard
                        key={c.id}
                        config={c}
                        selected={transport === 'pull' && sourceConfigId === c.id}
                        onSelect={() => {
                          if (choicesLocked) return;
                          setTransport('pull');
                          setSelectedPullProvider(null);
                          setShowListenerConfigs(true);
                          setSourceConfigId(c.id);
                        }}
                        disabledReason={pairing.usable ? undefined : pairing.reason}
                        frozen={choicesLocked && sourceConfigId !== c.id}
                      />
                    );
                  })}
                </div>
              </CollapsibleContent>
            </Collapsible>
          )}

          {transport === 'pull' && sourceConfigId && otherTargets.length > 0 && (
            <ExistingTargetsPanel targets={otherTargets} onUseTarget={onUseTarget} />
          )}
          </div>
        </div>

        {prepareError && (
          <div
            className="rounded-md border border-destructive/40 bg-destructive/[0.06] px-3.5 py-2.5 text-[12px]"
            role="alert"
            data-testid="transport-error"
          >
            <div className="text-foreground">Could not finish this step: {prepareError}</div>
            {onSkipPrepare ? (
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <span className="text-muted-foreground">
                  The source is saved. Try again, or go on and finish setup on the next step.
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-6 px-2 text-[11px]"
                  onClick={onSkipPrepare}
                  data-testid="transport-skip"
                >
                  Continue without this
                </Button>
              </div>
            ) : (
              <div className="mt-1 text-muted-foreground">
                Your choices are kept. The source has to be created before you can go on, so change a choice above and
                press Continue again.
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function PullSourceDropdown({
  providerLabel,
  configs,
  selectedId,
  onSelect,
  pairingFor,
  choicesLocked,
  canCreatePull,
  onAddNew,
}: {
  providerLabel: string;
  configs: SourceConfigWithEvents[];
  selectedId: string;
  onSelect: (id: string) => void;
  pairingFor: (config: SourceConfigWithEvents) => SourceConfigPairing;
  choicesLocked: boolean;
  canCreatePull: boolean;
  onAddNew: () => void;
}) {
  const selected = configs.find((c) => c.id === selectedId) ?? null;
  const selectedPairing = selected ? pairingFor(selected) : null;
  const hasUsableSelected = Boolean(selected && selectedPairing?.usable);

  const [open, setOpen] = useState(!hasUsableSelected && !choicesLocked);
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (choicesLocked) {
      setOpen(false);
    } else if (!hasUsableSelected) {
      setOpen(true);
    }
  }, [choicesLocked, hasUsableSelected]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return configs;
    return configs.filter((c) => {
      const hay = [c.name, summarizePullTarget(c), c.config_type]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [configs, query]);

  const SelectedIcon = selected ? SOURCE_ICON_FOR_TYPE(selected.config_type) : Cloud;
  const selectedEvents = selected ? formatEventsCount(selected.events_24h) : null;

  return (
    <div className="space-y-2" data-testid="pull-source-dropdown">
      <button
        type="button"
        disabled={choicesLocked}
        aria-expanded={open}
        aria-haspopup="listbox"
        data-testid={!open && selected ? `source-config-${selected.id}` : 'pull-source-dropdown-trigger'}
        onClick={() => {
          if (!choicesLocked) setOpen((v) => !v);
        }}
        className={cn(
          'w-full flex items-center gap-2.5 rounded-md border px-3 py-2 text-left transition-colors',
          selected && selectedPairing?.usable
            ? 'border-primary bg-primary/[0.08]'
            : 'border-border bg-card hover:bg-muted/40',
          choicesLocked && 'cursor-default',
        )}
      >
        <div
          className={cn(
            'shrink-0 w-7 h-7 rounded flex items-center justify-center',
            selected && selectedPairing?.usable
              ? 'bg-primary/15 text-primary'
              : 'bg-muted text-muted-foreground',
          )}
        >
          <SelectedIcon className="w-3.5 h-3.5" strokeWidth={1.5} />
        </div>
        <div className="min-w-0 flex-1">
          {selected ? (
            <>
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[12px] font-medium text-foreground truncate">{selected.name}</span>
                {selectedPairing?.usable && (
                  <span className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-primary shrink-0">
                    <Check className="w-3 h-3" strokeWidth={1.5} />
                    Selected
                  </span>
                )}
              </div>
              <MetaRow className="mt-0.5 gap-x-3 text-[10.5px] min-w-0">
                <span className="font-mono truncate">{summarizePullTarget(selected)}</span>
                <span className="font-mono shrink-0 text-muted-foreground/70 tabular-nums">
                  {selectedEvents ? `${selectedEvents} / 24h` : 'no traffic yet'}
                </span>
              </MetaRow>
            </>
          ) : (
            <div className="text-[12px] text-muted-foreground">
              Select a {providerLabel} pull source ({configs.length} available)…
            </div>
          )}
        </div>
        {!choicesLocked && (
          <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground shrink-0">
            {selected && configs.length > 1 ? 'Switch' : null}
            <ChevronDown className={cn('w-3.5 h-3.5 transition-transform', open && 'rotate-180')} strokeWidth={1.5} />
          </span>
        )}
      </button>

      {open && !choicesLocked && (
        <div
          className="rounded-md border border-border bg-card overflow-hidden"
          data-testid="pull-source-dropdown-menu"
        >
          {configs.length > 1 && (
            <div className="relative border-b border-border px-2.5 py-1.5 bg-muted/20">
              <SearchIcon
                className="w-3.5 h-3.5 text-muted-foreground absolute left-4 top-1/2 -translate-y-1/2"
                strokeWidth={1.5}
              />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={`Search ${configs.length} ${providerLabel} pull sources by name or target…`}
                aria-label={`Search ${providerLabel} pull sources`}
                data-testid="pull-source-search"
                className="h-7 pl-7 text-[11.5px] bg-background"
              />
            </div>
          )}

          <div
            role="listbox"
            aria-label={`${providerLabel} pull sources`}
            className="max-h-56 overflow-y-auto divide-y divide-border/60"
          >
            {filtered.length === 0 ? (
              <div className="px-3 py-4 text-center text-[11.5px] text-muted-foreground">
                No {providerLabel} pull sources match &ldquo;{query}&rdquo;.
              </div>
            ) : (
              filtered.map((c) => {
                const pairing = pairingFor(c);
                const disabled = !pairing.usable;
                const isSelected = selectedId === c.id;
                const events = formatEventsCount(c.events_24h);
                return (
                  <button
                    key={c.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    disabled={disabled}
                    aria-disabled={disabled || undefined}
                    data-testid={`source-config-${c.id}`}
                    onClick={() => {
                      if (disabled) return;
                      onSelect(c.id);
                      setOpen(false);
                      setQuery('');
                    }}
                    className={cn(
                      'w-full flex items-start justify-between gap-2.5 px-3 py-2 text-left transition-colors',
                      disabled
                        ? 'opacity-60 cursor-not-allowed bg-card'
                        : isSelected
                          ? 'bg-primary/[0.08]'
                          : 'hover:bg-muted/40',
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[12px] font-medium text-foreground truncate">{c.name}</span>
                        {isSelected && <Check className="w-3 h-3 text-primary shrink-0" strokeWidth={1.5} />}
                      </div>
                      <div className="font-mono text-[10.5px] text-muted-foreground truncate mt-0.5">
                        {summarizePullTarget(c)}
                      </div>
                      {!pairing.usable && (
                        <div className="text-[11px] text-warning mt-0.5" data-testid={`source-config-${c.id}-reason`}>
                          {pairing.reason}
                        </div>
                      )}
                    </div>
                    <span className="font-mono text-[10.5px] text-muted-foreground shrink-0 pt-0.5 tabular-nums">
                      {events ? `${events} / 24h` : 'no traffic yet'}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          {canCreatePull && (
            <div className="border-t border-border bg-muted/20 px-2.5 py-1.5 flex items-center justify-between">
              <span className="text-[10.5px] text-muted-foreground">Need a separate queue or subscription?</span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 gap-1 text-[11px] text-primary"
                onClick={() => {
                  setOpen(false);
                  onAddNew();
                }}
              >
                <Plus className="w-3 h-3" strokeWidth={1.5} />
                Set up new {providerLabel}
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function SourceConfigCard({
  config,
  selected,
  onSelect,
  disabledReason,
  frozen,
}: {
  config: SourceConfigWithEvents;
  selected: boolean;
  onSelect: () => void;
  frozen?: boolean;
  disabledReason?: string;
}) {
  const Icon = SOURCE_ICON_FOR_TYPE(config.config_type);
  const events = formatEventsCount(config.events_24h);
  const disabled = Boolean(disabledReason) || Boolean(frozen);
  return (
    <button
      type="button"
      onClick={onSelect}
      disabled={disabled}
      aria-disabled={disabled || undefined}
      data-testid={`source-config-${config.id}`}
      className={cn(
        'flex items-start gap-2.5 p-2.5 rounded-md border text-left transition-colors',
        disabled
          ? 'border-border bg-card opacity-60 cursor-not-allowed'
          : selected
            ? 'border-primary bg-primary/[0.08]'
            : 'border-border bg-card hover:border-input hover:bg-foreground/[0.03]',
      )}
    >
      <div
        className={cn(
          'shrink-0 w-7 h-7 rounded flex items-center justify-center mt-0.5',
          selected ? 'bg-primary/15 text-primary' : 'bg-muted text-muted-foreground',
        )}
      >
        <Icon className="w-3.5 h-3.5" strokeWidth={1.5} />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-1.5">
          <span className="text-[12px] font-medium text-foreground truncate">{config.name}</span>
          {selected && (
            <span className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-primary shrink-0">
              <Check className="w-3 h-3" strokeWidth={1.5} />
              Selected
            </span>
          )}
        </div>
        <div className="text-[10.5px] font-mono text-muted-foreground truncate mt-0.5">
          {isPullConfigType(config.config_type)
            ? summarizePullTarget(config)
            : (SOURCE_TYPE_LABEL[config.config_type] ?? config.config_type)}
        </div>
        <div className="text-[10.5px] font-mono text-muted-foreground/75 mt-0.5 tabular-nums">
          {events ? `${events} / 24h` : 'no traffic yet'}
        </div>
        {disabledReason && (
          <div className="text-[11px] text-muted-foreground mt-1" data-testid={`source-config-${config.id}-reason`}>
            {disabledReason}
          </div>
        )}
      </div>
    </button>
  );
}

function ExistingTargetsPanel({
  targets,
  onUseTarget,
}: {
  targets: RoutingRule[];
  onUseTarget: (target: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-3 rounded-md border border-border bg-card/40">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full px-3 py-2 flex items-center gap-2 text-left"
      >
        <RouteIcon className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
        <span className="text-[11px] text-foreground/80">
          This <Term nested id="transport">transport</Term> already routes to{' '}
          <span className="font-mono">{targets.length}</span> existing target{targets.length === 1 ? '' : 's'}
        </span>
        <span className="flex-1" />
        <ChevronDown
          className={cn('w-3 h-3 text-muted-foreground transition-transform', open && 'rotate-180')}
          strokeWidth={1.5}
        />
      </button>
      {open && (
        <div className="px-3 pb-3 flex flex-wrap gap-1.5 border-t border-border pt-2">
          {targets.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => onUseTarget(t.target_source_type)}
              className="font-mono text-[10.5px] px-2 h-6 rounded border border-border bg-card hover:border-primary/40 hover:bg-primary/[0.08]"
              title="Reuse this routing target instead of creating a new one"
            >
              {t.target_source_type}
            </button>
          ))}
          <span className="text-[10px] text-muted-foreground/60 self-center">
            click a target to register the parser under it
          </span>
        </div>
      )}
    </div>
  );
}

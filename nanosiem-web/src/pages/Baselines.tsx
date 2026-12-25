// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Unified Baselines & Rarity workspace (2.7.3-rc.1 WS-E).
 *
 * - On `nano/spool` (`capabilities.continuousBaselines === true`), exposes 4
 *   tabs: `Unusual activity`, `Baselines` (Entity + Web & API routes),
 *   `Definitions` (built-in, pack, and custom OCSF baselines), and `Rarity`
 *   (existing fleet prevalence explorer).
 * - On legacy ClickHouse installs (`!capabilities.continuousBaselines`), renders
 *   ONLY the `Rarity` tab and never issues `/api/baselines/*` requests.
 * - `/prevalence` renders this same page with `defaultTab="rarity"` so existing
 *   links, bookmarks, and e2e tests keep working seamlessly.
 */

import { useCallback, useId, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CalendarClock,
  ExternalLink,
  Plus,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '@/lib/api';
import type {
  BaselineChangeWindowKind,
  BaselineChangeWindowScopeKind,
  BaselineDefinitionsListResponse,
  BaselineEntityKind,
  BaselineEntityTier,
  BaselineEpisodeDetailResponse,
  BaselineHealthResponse,
} from '@/lib/api/baselines';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import {
  baselinesActions,
  baselinesSuggestions,
  buildBaselinesPageContext,
  type BaselinesDefinitionsSnapshot,
  type BaselinesPivtState,
  type BaselinesUnusualSnapshot,
} from '@/pages/baselines/baselinesPivt';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { PageHeader } from '@/components/ui/page-header';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PrevalenceContent } from '@/pages/Prevalence';
import { UnusualActivityTab } from '@/components/baselines/UnusualActivityTab';
import { BaselinesExplorerTab } from '@/components/baselines/BaselinesExplorerTab';
import { BaselineDefinitionsTab } from '@/components/baselines/BaselineDefinitionsTab';
import { formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';

export type BaselinesTab = 'unusual' | 'baselines' | 'definitions' | 'rarity';

const VALID_TABS = new Set<BaselinesTab>(['unusual', 'baselines', 'definitions', 'rarity']);

const ENTITY_KIND_OPTIONS: Array<{ value: BaselineEntityKind; label: string }> = [
  { value: 'host', label: 'Host' },
  { value: 'user', label: 'User' },
  { value: 'service', label: 'Service account' },
  { value: 'principal', label: 'Cloud principal' },
  { value: 'ip', label: 'IP' },
  { value: 'domain', label: 'Domain' },
  { value: 'app', label: 'App' },
];

const ENTITY_TIER_OPTIONS: Array<{ value: BaselineEntityTier; label: string }> = [
  { value: 'tier0', label: 'Tier-0 (crown jewel)' },
  { value: 'tier1', label: 'Tier-1 (elevated)' },
  { value: 'standard', label: 'Standard' },
];

const WINDOW_SCOPE_OPTIONS: Array<{ value: BaselineChangeWindowScopeKind; label: string }> = [
  { value: 'tenant', label: 'Tenant-wide' },
  { value: 'cohort', label: 'Cohort' },
  { value: 'entity', label: 'Entity' },
  { value: 'relation', label: 'Relation' },
];

function parseTab(raw: string | null): BaselinesTab | null {
  if (raw && VALID_TABS.has(raw as BaselinesTab)) {
    return raw as BaselinesTab;
  }
  return null;
}

function defaultDatetimeLocal(offsetMinutes: number): string {
  const d = new Date(Date.now() + offsetMinutes * 60_000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function BaselinesControlsSheet({
  open,
  onOpenChange,
  includeShadow,
  onIncludeShadowChange,
  shadowCount,
  onFilterAutoHandled,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  includeShadow: boolean;
  onIncludeShadowChange: (next: boolean) => void;
  shadowCount: number | null;
  onFilterAutoHandled: () => void;
}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const shadowSwitchId = useId();
  const tagKindId = useId();
  const tagValueId = useId();
  const tagTierId = useId();
  const tagCohortId = useId();
  const tagNotesId = useId();

  const winTitleId = useId();
  const winKindId = useId();
  const winScopeKindId = useId();
  const winScopeValueId = useId();
  const winStartsId = useId();
  const winEndsId = useId();
  const winReasonId = useId();

  const [entityKind, setEntityKind] = useState<BaselineEntityKind>('host');
  const [entityValue, setEntityValue] = useState('');
  const [tier, setTier] = useState<BaselineEntityTier>('tier0');
  const [cohort, setCohort] = useState('');
  const [notes, setNotes] = useState('');

  const [winTitle, setWinTitle] = useState('');
  const [winKind, setWinKind] = useState<BaselineChangeWindowKind>('change');
  const [winScopeKind, setWinScopeKind] = useState<BaselineChangeWindowScopeKind>('tenant');
  const [winScopeValue, setWinScopeValue] = useState('*');
  const [winStartsAt, setWinStartsAt] = useState(() => defaultDatetimeLocal(0));
  const [winEndsAt, setWinEndsAt] = useState(() => defaultDatetimeLocal(120));
  const [winReason, setWinReason] = useState('');

  const healthQuery = useQuery({
    queryKey: ['baselines', 'health', 30],
    queryFn: ({ signal }) =>
      typeof api.baselines.getHealth === 'function'
        ? api.baselines.getHealth(30, signal)
        : Promise.resolve(null),
    enabled: open,
    staleTime: 60_000,
  });

  const tagsQuery = useQuery({
    queryKey: ['baselines', 'entity-tags'],
    queryFn: ({ signal }) =>
      typeof api.baselines.listEntityTags === 'function'
        ? api.baselines.listEntityTags(undefined, signal)
        : Promise.resolve({ items: [], total: 0 }),
    enabled: open,
  });

  const windowsQuery = useQuery({
    queryKey: ['baselines', 'change-windows'],
    queryFn: ({ signal }) =>
      typeof api.baselines.listChangeWindows === 'function'
        ? api.baselines.listChangeWindows(undefined, signal)
        : Promise.resolve({ items: [], total: 0, activeCount: 0 }),
    enabled: open,
  });

  const upsertTagMutation = useMutation({
    mutationFn: () => {
      const trimmedCohort = cohort.trim();
      const trimmedNotes = notes.trim();
      return api.baselines.upsertEntityTag({
        entityKind,
        entityValue: entityValue.trim(),
        tier,
        ...(trimmedCohort ? { cohort: trimmedCohort } : {}),
        ...(trimmedNotes ? { notes: trimmedNotes } : {}),
      });
    },
    onSuccess: (saved) => {
      setEntityValue('');
      setCohort('');
      setNotes('');
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'entity-tags'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      toast({
        title: 'Entity tag saved',
        description: `${saved.entityValue} tagged as ${saved.tier}.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Could not save entity tag',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const deleteTagMutation = useMutation({
    mutationFn: (id: string) => api.baselines.deleteEntityTag(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'entity-tags'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      toast({ title: 'Entity tag removed' });
    },
    onError: (err) => {
      toast({
        title: 'Could not delete entity tag',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const createWindowMutation = useMutation({
    mutationFn: () => {
      const startsIso = new Date(winStartsAt).toISOString();
      const endsIso = new Date(winEndsAt).toISOString();
      return api.baselines.createChangeWindow({
        title: winTitle.trim(),
        windowKind: winKind,
        scopeKind: winScopeKind,
        scopeValue: winScopeValue.trim(),
        startsAt: startsIso,
        endsAt: endsIso,
        reason: winReason.trim() || null,
      });
    },
    onSuccess: (created) => {
      setWinTitle('');
      setWinReason('');
      setWinStartsAt(defaultDatetimeLocal(0));
      setWinEndsAt(defaultDatetimeLocal(120));
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'change-windows'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      toast({
        title: 'Change window scheduled',
        description: created.title,
      });
    },
    onError: (err) => {
      toast({
        title: 'Could not schedule change window',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const cancelWindowMutation = useMutation({
    mutationFn: (id: string) => api.baselines.cancelChangeWindow(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'change-windows'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      toast({ title: 'Change window cancelled' });
    },
    onError: (err) => {
      toast({
        title: 'Could not cancel change window',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const health = healthQuery.data ?? null;
  const tags = tagsQuery.data?.items ?? [];
  const windows = windowsQuery.data?.items ?? [];
  const precisionPct =
    health?.overall.precisionAtEscalation != null
      ? Math.round(health.overall.precisionAtEscalation * 100)
      : null;

  return (
    <DetailSheet
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      data-testid="baselines-controls-sheet"
      breadcrumb={['Detect', 'Baselines', 'Controls']}
      icon={<SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />}
      title="Baseline controls"
      description="Configure shadow soak visibility, calibration health, Tier-0 assets, and change windows."
      footer={
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => onOpenChange(false)}
          className="h-7 text-[11.5px]"
        >
          Close
        </Button>
      }
    >
      <div className="flex flex-col gap-5">
        {/* Shadow soak display toggle */}
        <section
          aria-labelledby="controls-shadow-heading"
          data-testid="controls-shadow-section"
          className="flex items-center justify-between gap-4 rounded-md border border-border bg-card/40 px-3.5 py-3"
        >
          <div className="min-w-0">
            <label
              id="controls-shadow-heading"
              htmlFor={shadowSwitchId}
              className="flex items-center gap-2 text-[12.5px] font-medium text-foreground cursor-pointer"
            >
              Show shadow soak episodes
              {shadowCount != null && (
                <span
                  data-testid="baselines-shadow-count"
                  className="font-mono text-[11px] font-normal tabular-nums text-muted-foreground"
                >
                  ({shadowCount})
                </span>
              )}
            </label>
            <p className="mt-0.5 text-[11.5px] text-muted-foreground">
              Include shadow soak lanes in the Unusual activity list while baselines warm up.
            </p>
          </div>
          <Switch
            id={shadowSwitchId}
            data-testid="baselines-show-shadow-toggle"
            checked={includeShadow}
            onCheckedChange={onIncludeShadowChange}
            className="h-5 w-9 shrink-0"
          />
        </section>

        {/* 30d Calibration & Precision summary */}
        <section
          aria-labelledby="controls-calibration-heading"
          data-testid="controls-calibration-section"
          className="flex flex-col gap-3 rounded-md border border-border bg-card/40 p-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2
              id="controls-calibration-heading"
              className="text-[12.5px] font-semibold text-foreground"
            >
              30d Calibration &amp; Precision
            </h2>
            <Link
              to="/hunts/knowledge?tab=suppressions"
              data-testid="controls-unified-suppressions-link"
              onClick={() => onOpenChange(false)}
              className="inline-flex shrink-0 items-center gap-1 text-[11.5px] font-medium text-primary/90 hover:text-primary hover:underline"
            >
              Unified Suppressions
              {health && health.activeAgentSuppressionsCount > 0 && (
                <span className="font-mono tabular-nums">
                  ({health.activeAgentSuppressionsCount})
                </span>
              )}
              <ExternalLink className="h-3 w-3" strokeWidth={1.5} />
            </Link>
          </div>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-border/60 pt-2.5 text-[12px]">
            <div className="flex items-baseline gap-2" data-testid="baselines-health-precision">
              <span className="text-muted-foreground">30d precision</span>
              <span className="font-mono tabular-nums text-foreground">
                {precisionPct != null ? `${precisionPct}%` : '-'}
              </span>
              {health && health.overall.confirmed + health.overall.benignFp > 0 && (
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  ({health.overall.confirmed}/{health.overall.confirmed + health.overall.benignFp})
                </span>
              )}
            </div>

            <div className="flex items-baseline gap-2">
              <span className="text-muted-foreground">Auto-handled by pivt</span>
              {health && health.overall.totalAutoSuppressed > 0 ? (
                <button
                  type="button"
                  data-testid="baselines-auto-handled-filter"
                  onClick={onFilterAutoHandled}
                  className="font-mono tabular-nums text-primary underline-offset-2 hover:underline"
                >
                  {health.overall.totalAutoSuppressed}
                </button>
              ) : (
                <span
                  data-testid="baselines-auto-handled-filter"
                  className="font-mono tabular-nums text-foreground"
                >
                  {health?.overall.totalAutoSuppressed ?? 0}
                </span>
              )}
            </div>

            <div className="flex items-baseline gap-2" data-testid="baselines-active-windows-count">
              <span className="text-muted-foreground">Active change windows</span>
              <span className="font-mono tabular-nums text-foreground">
                {health?.activeChangeWindowsCount ?? windowsQuery.data?.activeCount ?? 0}
              </span>
            </div>
          </div>
        </section>

        {/* Section 1: Tier-0 & Cohorts */}
        <section
          aria-labelledby="controls-tags-heading"
          data-testid="controls-entity-tags-section"
          className="flex flex-col gap-3 rounded-md border border-border bg-card/40 p-3.5"
        >
          <div className="flex items-center justify-between gap-2">
            <h2
              id="controls-tags-heading"
              className="flex items-center gap-1.5 text-[12.5px] font-semibold text-foreground"
            >
              <ShieldAlert className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
              Tier-0 &amp; Cohorts
            </h2>
            <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
              {tagsQuery.data?.total ?? tags.length} tagged
            </span>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!entityValue.trim()) return;
              upsertTagMutation.mutate();
            }}
            className="grid grid-cols-1 gap-2 rounded-sm border border-border/80 bg-background/60 p-2.5 sm:grid-cols-12"
          >
            <div className="flex flex-col gap-1 sm:col-span-3">
              <label htmlFor={tagKindId} className="text-[11px] font-medium text-muted-foreground">
                Kind
              </label>
              <Select
                name="entityKind"
                value={entityKind}
                onValueChange={(v) => setEntityKind(v as BaselineEntityKind)}
              >
                <SelectTrigger
                  id={tagKindId}
                  className="h-7 rounded-sm bg-background px-2 py-1 text-[11.5px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ENTITY_KIND_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value} className="text-[11.5px]">
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1 sm:col-span-5">
              <label htmlFor={tagValueId} className="text-[11px] font-medium text-muted-foreground">
                Entity value
              </label>
              <input
                id={tagValueId}
                name="entityValue"
                type="text"
                required
                value={entityValue}
                onChange={(e) => setEntityValue(e.target.value)}
                placeholder="dc-01.corp.local or admin@corp.io"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="h-7 rounded-sm border border-border bg-background px-2 font-mono text-[11.5px] text-foreground outline-none placeholder:font-sans placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-4">
              <label htmlFor={tagTierId} className="text-[11px] font-medium text-muted-foreground">
                Tier
              </label>
              <Select
                name="tier"
                value={tier}
                onValueChange={(v) => setTier(v as BaselineEntityTier)}
              >
                <SelectTrigger
                  id={tagTierId}
                  className="h-7 rounded-sm bg-background px-2 py-1 text-[11.5px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ENTITY_TIER_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value} className="text-[11.5px]">
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1 sm:col-span-4">
              <label htmlFor={tagCohortId} className="text-[11px] font-medium text-muted-foreground">
                Cohort
              </label>
              <input
                id={tagCohortId}
                name="cohort"
                type="text"
                value={cohort}
                onChange={(e) => setCohort(e.target.value)}
                placeholder="domain-controllers"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="h-7 rounded-sm border border-border bg-background px-2 font-mono text-[11.5px] text-foreground outline-none placeholder:font-sans placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-6">
              <label htmlFor={tagNotesId} className="text-[11px] font-medium text-muted-foreground">
                Notes
              </label>
              <input
                id={tagNotesId}
                name="notes"
                type="text"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Optional asset context"
                className="h-7 rounded-sm border border-border bg-background px-2 text-[11.5px] text-foreground outline-none placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex items-end sm:col-span-2">
              <Button
                type="submit"
                size="sm"
                disabled={upsertTagMutation.isPending || !entityValue.trim()}
                data-testid="controls-add-tag-btn"
                className="h-7 w-full gap-1 text-[11px]"
              >
                {upsertTagMutation.isPending ? (
                  <LoadingIcon className="h-3 w-3" />
                ) : (
                  <Plus className="h-3 w-3" strokeWidth={1.5} />
                )}
                Save
              </Button>
            </div>
          </form>

          {tagsQuery.isLoading ? (
            <div className="flex items-center gap-2 py-3 text-[11px] text-muted-foreground">
              <LoadingIcon className="h-3.5 w-3.5" />
              Loading entity tags...
            </div>
          ) : tags.length === 0 ? (
            <div className="py-3 text-[11.5px] text-muted-foreground">
              No Tier-0 assets or cohorts configured yet.
            </div>
          ) : (
            <ul className="divide-y divide-border/60 rounded-sm border border-border bg-background/50">
              {tags.map((t) => (
                <li
                  key={t.id}
                  data-testid="controls-entity-tag-row"
                  className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 text-[11.5px]"
                >
                  <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                    <span
                      className={cn(
                        'font-mono text-[10.5px]',
                        t.tier === 'tier0'
                          ? 'font-semibold text-destructive'
                          : t.tier === 'tier1'
                            ? 'text-amber-700 dark:text-amber-300'
                            : 'text-muted-foreground',
                      )}
                    >
                      {t.tier}
                    </span>
                    <span className="font-mono text-[10.5px] text-muted-foreground">
                      {t.entityKind}
                    </span>
                    <span className="truncate font-mono font-medium text-foreground">
                      {t.entityValue}
                    </span>
                    {t.cohort && (
                      <span className="font-mono text-[10.5px] text-muted-foreground">
                        {t.cohort}
                      </span>
                    )}
                    {t.notes && (
                      <span className="truncate text-[11px] text-muted-foreground">{t.notes}</span>
                    )}
                  </div>
                  <button
                    type="button"
                    aria-label={`Delete tag for ${t.entityValue}`}
                    data-testid={`controls-delete-tag-${t.id}`}
                    disabled={deleteTagMutation.isPending}
                    onClick={() => deleteTagMutation.mutate(t.id)}
                    className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-destructive disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Section 2: Change Windows */}
        <section
          aria-labelledby="controls-windows-heading"
          data-testid="controls-change-windows-section"
          className="flex flex-col gap-3 rounded-md border border-border bg-card/40 p-3.5"
        >
          <div className="flex items-center justify-between gap-2">
            <h2
              id="controls-windows-heading"
              className="flex items-center gap-1.5 text-[12.5px] font-semibold text-foreground"
            >
              <CalendarClock className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
              Change Windows
            </h2>
            <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
              {windows.length} scheduled
            </span>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!winTitle.trim() || !winScopeValue.trim()) return;
              createWindowMutation.mutate();
            }}
            className="grid grid-cols-1 gap-2 rounded-sm border border-border/80 bg-background/60 p-2.5 sm:grid-cols-12"
          >
            <div className="flex flex-col gap-1 sm:col-span-6">
              <label htmlFor={winTitleId} className="text-[11px] font-medium text-muted-foreground">
                Title
              </label>
              <input
                id={winTitleId}
                name="title"
                type="text"
                required
                value={winTitle}
                onChange={(e) => setWinTitle(e.target.value)}
                placeholder="Quarterly K8s node upgrade"
                className="h-7 rounded-sm border border-border bg-background px-2 text-[11.5px] text-foreground outline-none placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-3">
              <label htmlFor={winKindId} className="text-[11px] font-medium text-muted-foreground">
                Window kind
              </label>
              <Select
                name="windowKind"
                value={winKind}
                onValueChange={(v) => setWinKind(v as BaselineChangeWindowKind)}
              >
                <SelectTrigger
                  id={winKindId}
                  className="h-7 rounded-sm bg-background px-2 py-1 text-[11.5px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="change" className="text-[11.5px]">
                    Change
                  </SelectItem>
                  <SelectItem value="deploy" className="text-[11.5px]">
                    Deploy
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1 sm:col-span-3">
              <label
                htmlFor={winScopeKindId}
                className="text-[11px] font-medium text-muted-foreground"
              >
                Scope
              </label>
              <Select
                name="scopeKind"
                value={winScopeKind}
                onValueChange={(v) => {
                  const next = v as BaselineChangeWindowScopeKind;
                  setWinScopeKind(next);
                  setWinScopeValue(next === 'tenant' ? '*' : '');
                }}
              >
                <SelectTrigger
                  id={winScopeKindId}
                  className="h-7 rounded-sm bg-background px-2 py-1 text-[11.5px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {WINDOW_SCOPE_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value} className="text-[11.5px]">
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1 sm:col-span-4">
              <label
                htmlFor={winScopeValueId}
                className="text-[11px] font-medium text-muted-foreground"
              >
                Scope value
              </label>
              <input
                id={winScopeValueId}
                name="scopeValue"
                type="text"
                required
                value={winScopeValue}
                onChange={(e) => setWinScopeValue(e.target.value)}
                placeholder={winScopeKind === 'tenant' ? '*' : `Target ${winScopeKind}`}
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="h-7 rounded-sm border border-border bg-background px-2 font-mono text-[11.5px] text-foreground outline-none placeholder:font-sans placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-4">
              <label htmlFor={winStartsId} className="text-[11px] font-medium text-muted-foreground">
                Starts at
              </label>
              <input
                id={winStartsId}
                name="startsAt"
                type="datetime-local"
                required
                value={winStartsAt}
                onChange={(e) => setWinStartsAt(e.target.value)}
                className="h-7 rounded-sm border border-border bg-background px-2 font-mono text-[11px] text-foreground outline-none focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-4">
              <label htmlFor={winEndsId} className="text-[11px] font-medium text-muted-foreground">
                Ends at
              </label>
              <input
                id={winEndsId}
                name="endsAt"
                type="datetime-local"
                required
                value={winEndsAt}
                onChange={(e) => setWinEndsAt(e.target.value)}
                className="h-7 rounded-sm border border-border bg-background px-2 font-mono text-[11px] text-foreground outline-none focus:border-primary/50"
              />
            </div>
            <div className="flex flex-col gap-1 sm:col-span-9">
              <label htmlFor={winReasonId} className="text-[11px] font-medium text-muted-foreground">
                Reason / change ticket
              </label>
              <input
                id={winReasonId}
                name="reason"
                type="text"
                value={winReason}
                onChange={(e) => setWinReason(e.target.value)}
                placeholder="CHG-10421 planned rollout"
                className="h-7 rounded-sm border border-border bg-background px-2 text-[11.5px] text-foreground outline-none placeholder:text-muted-foreground focus:border-primary/50"
              />
            </div>
            <div className="flex items-end sm:col-span-3">
              <Button
                type="submit"
                size="sm"
                disabled={
                  createWindowMutation.isPending || !winTitle.trim() || !winScopeValue.trim()
                }
                data-testid="controls-add-window-btn"
                className="h-7 w-full gap-1 text-[11px]"
              >
                {createWindowMutation.isPending ? (
                  <LoadingIcon className="h-3 w-3" />
                ) : (
                  <Plus className="h-3 w-3" strokeWidth={1.5} />
                )}
                Schedule
              </Button>
            </div>
            <div className="text-[10.5px] text-muted-foreground sm:col-span-12">
              Admin session required. Max 72h for tenant-wide (*), 14d for scoped windows; past or
              backdated windows are rejected.
            </div>
          </form>

          {windowsQuery.isLoading ? (
            <div className="flex items-center gap-2 py-3 text-[11px] text-muted-foreground">
              <LoadingIcon className="h-3.5 w-3.5" />
              Loading change windows...
            </div>
          ) : windows.length === 0 ? (
            <div className="py-3 text-[11.5px] text-muted-foreground">
              No active or upcoming change windows scheduled.
            </div>
          ) : (
            <ul className="divide-y divide-border/60 rounded-sm border border-border bg-background/50">
              {windows.map((w) => (
                <li
                  key={w.id}
                  data-testid="controls-change-window-row"
                  className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-[11.5px]"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="font-medium text-foreground">{w.title}</span>
                      <span className="font-mono text-[10.5px] text-muted-foreground">
                        {w.windowKind}
                      </span>
                      <span className="font-mono text-[10.5px] text-muted-foreground">
                        {w.scopeKind}:{w.scopeValue}
                      </span>
                      {w.active && (
                        <span className="text-[10.5px] font-medium text-primary">active</span>
                      )}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                      <span>
                        {formatUTCCompact(w.startsAt)} to {formatUTCCompact(w.endsAt)}
                      </span>
                      {w.reason && <span className="font-sans text-[11px]">{w.reason}</span>}
                    </div>
                  </div>
                  <button
                    type="button"
                    aria-label={`Cancel change window ${w.title}`}
                    data-testid={`controls-cancel-window-${w.id}`}
                    disabled={cancelWindowMutation.isPending}
                    onClick={() => cancelWindowMutation.mutate(w.id)}
                    className="inline-flex h-6 items-center gap-1 rounded-sm border border-border bg-card px-2 text-[10.5px] text-muted-foreground transition-colors hover:bg-accent hover:text-destructive disabled:opacity-50"
                  >
                    <X className="h-3 w-3" strokeWidth={1.5} />
                    Cancel
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </DetailSheet>
  );
}

export function Baselines({ defaultTab = 'unusual' }: { defaultTab?: BaselinesTab } = {}) {
  const { capabilities } = useCapabilities();
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const supportsContinuous = Boolean(capabilities.continuousBaselines);
  const [searchParams, setSearchParams] = useSearchParams();
  const [controlsOpen, setControlsOpen] = useState(false);
  const [includeShadow, setIncludeShadow] = useState(false);
  const [unusualStatus, setUnusualStatus] = useState('all');
  const [unusualCounts, setUnusualCounts] = useState<{
    total: number;
    shadowCount: number;
  } | null>(null);

  const urlTab = parseTab(searchParams.get('tab'));
  const urlEpisodeId = searchParams.get('episode')?.trim() || null;
  const activeTab: BaselinesTab = supportsContinuous
    ? (urlTab ?? (urlEpisodeId ? 'unusual' : defaultTab))
    : 'rarity';

  const initialSubject = searchParams.get('subject') ?? '';
  const initialHost = searchParams.get('host') ?? '';

  const unusualSnapshotRef = useRef<BaselinesUnusualSnapshot | null>(null);
  const definitionsSnapshotRef = useRef<BaselinesDefinitionsSnapshot | null>(null);
  const [, setPivtSummarySig] = useState('');

  const handleUnusualLoadedCounts = useCallback(
    (counts: { total: number; shadowCount: number }) => {
      setUnusualCounts((prev) =>
        prev && prev.total === counts.total && prev.shadowCount === counts.shadowCount
          ? prev
          : counts,
      );
    },
    [],
  );

  const handleUnusualStateChange = useCallback((snapshot: BaselinesUnusualSnapshot) => {
    unusualSnapshotRef.current = snapshot;
    const prec = snapshot.health?.overall.precisionAtEscalation;
    const sig = `u:${snapshot.total}:${snapshot.shadowCount}:${snapshot.selectedEpisodeId ?? ''}:${prec ?? ''}`;
    setPivtSummarySig((prev) => (prev === sig ? prev : sig));
  }, []);

  const handleDefinitionsStateChange = useCallback((snapshot: BaselinesDefinitionsSnapshot) => {
    definitionsSnapshotRef.current = snapshot;
    const prec = snapshot.health?.overall.precisionAtEscalation;
    const sig = `d:${snapshot.counts.total}:${snapshot.counts.enabled}:${snapshot.counts.custom}:${snapshot.selectedDefinition?.slug ?? ''}:${snapshot.isEditingFormOpen ? '1' : '0'}:${prec ?? ''}`;
    setPivtSummarySig((prev) => (prev === sig ? prev : sig));
  }, []);

  const canRuleEpisode =
    hasPermission('alerts:close') ||
    hasPermission('detections:edit') ||
    hasPermission('cases:close') ||
    hasPermission('hunts:manage');

  const readPivtState = useCallback((): BaselinesPivtState => {
    const unusual = unusualSnapshotRef.current;
    const definitions = definitionsSnapshotRef.current;
    const cachedHealth =
      queryClient.getQueryData<BaselineHealthResponse | null>(['baselines', 'health', 30]) ?? null;
    const activeEpId = urlEpisodeId ?? unusual?.selectedEpisodeId ?? null;
    const selectedEpisodeDetail = activeEpId
      ? (queryClient.getQueryData<BaselineEpisodeDetailResponse>([
          'baselines',
          'episode',
          activeEpId,
        ]) ?? null)
      : null;

    let definitionsWithCache = definitions;
    if (!definitionsWithCache && supportsContinuous) {
      const cachedDefs = queryClient.getQueryData<BaselineDefinitionsListResponse>([
        'baselines',
        'definitions',
      ]);
      if (cachedDefs) {
        definitionsWithCache = {
          filters: { origin: 'all', family: 'all', state: 'all', search: '' },
          definitions: cachedDefs.items,
          allDefinitions: cachedDefs.items,
          counts: {
            total: cachedDefs.total,
            enabled: cachedDefs.enabledCount,
            shadow: cachedDefs.shadowCount,
            builtin: cachedDefs.builtinCount,
            pack: cachedDefs.channelCount,
            custom: cachedDefs.customCount,
          },
          selectedDefinition: null,
          isEditingFormOpen: false,
          health: cachedHealth,
        };
      }
    }

    return {
      activeTab,
      supportsContinuous,
      controlsOpen,
      explorerSubject: initialSubject,
      explorerHost: initialHost,
      unusual,
      selectedEpisodeDetail,
      definitions: definitionsWithCache,
      health: cachedHealth ?? unusual?.health ?? definitions?.health ?? null,
    };
  }, [
    activeTab,
    supportsContinuous,
    controlsOpen,
    initialSubject,
    initialHost,
    urlEpisodeId,
    queryClient,
  ]);

  const pivtActions = useMemo(
    () =>
      baselinesActions({
        supportsContinuous: () => supportsContinuous,
        canRuleEpisode: () => canRuleEpisode,
        visibleDefinitions: () => {
          const snap = definitionsSnapshotRef.current;
          if (snap) return snap.allDefinitions;
          const cached = queryClient.getQueryData<BaselineDefinitionsListResponse>([
            'baselines',
            'definitions',
          ]);
          return cached?.items ?? [];
        },
        focusedDefinition: () => definitionsSnapshotRef.current?.selectedDefinition ?? null,
        visibleEpisodes: () => unusualSnapshotRef.current?.episodes ?? [],
        focusedEpisode: () => {
          const epId = urlEpisodeId ?? unusualSnapshotRef.current?.selectedEpisodeId ?? null;
          if (epId) {
            const cachedDetail = queryClient.getQueryData<BaselineEpisodeDetailResponse>([
              'baselines',
              'episode',
              epId,
            ]);
            if (cachedDetail?.episode) return cachedDetail.episode;
          }
          return unusualSnapshotRef.current?.selectedEpisode ?? null;
        },
        onDefinitionsChanged: () => {
          void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
          void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
          void queryClient.invalidateQueries({ queryKey: ['baselines', 'episodes'] });
        },
        onEpisodesChanged: () => {
          void queryClient.invalidateQueries({ queryKey: ['baselines', 'episodes'] });
          void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
          if (urlEpisodeId) {
            void queryClient.invalidateQueries({
              queryKey: ['baselines', 'episode', urlEpisodeId],
            });
          }
        },
      }),
    [supportsContinuous, canRuleEpisode, queryClient, urlEpisodeId],
  );

  const pivtState = readPivtState();
  usePivtPage({
    icon: 'Gauge',
    getContext: () => buildBaselinesPageContext(readPivtState()),
    actions: pivtActions,
    suggestions: baselinesSuggestions(pivtState),
  });

  useDocumentTitle(activeTab === 'rarity' && !supportsContinuous ? 'Baselines / Rarity' : 'Baselines');
  useBreadcrumbTitle('Baselines');

  const tabs = useMemo<Array<{ id: BaselinesTab; label: string }>>(() => {
    if (!supportsContinuous) {
      return [{ id: 'rarity', label: 'Rarity' }];
    }
    return [
      { id: 'unusual', label: 'Unusual activity' },
      { id: 'baselines', label: 'Baselines' },
      { id: 'definitions', label: 'Definitions' },
      { id: 'rarity', label: 'Rarity' },
    ];
  }, [supportsContinuous]);

  const handleSelectTab = (next: BaselinesTab) => {
    if (!supportsContinuous && next !== 'rarity') return;
    const params = new URLSearchParams(searchParams);
    params.set('tab', next);
    if (next !== 'baselines') {
      params.delete('subject');
      params.delete('host');
    }
    if (next !== 'unusual') {
      params.delete('episode');
    }
    setSearchParams(params, { replace: true });
  };

  const handleSelectedEpisodeChange = (episodeId: string | null) => {
    const params = new URLSearchParams(searchParams);
    if (episodeId) {
      params.set('episode', episodeId);
    } else {
      params.delete('episode');
    }
    setSearchParams(params, { replace: true });
  };

  return (
    <div className="flex flex-col px-6 pt-5 pb-6" data-testid="baselines-page">
      <PageHeader title="Baselines" />

      {/* Flat underline tab bar */}
      <div
        role="tablist"
        aria-label="Baselines views"
        className="mt-3 flex items-center gap-6 overflow-x-auto border-b border-border/80"
      >
        {tabs.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              id={`baselines-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => handleSelectTab(tab.id)}
              className={cn(
                'relative shrink-0 px-0.5 py-2.5 text-[12.5px] font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                selected
                  ? 'text-foreground after:absolute after:inset-x-0 after:bottom-0 after:border-b-2 after:border-primary'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              {tab.label}
              {tab.id === 'unusual' && unusualCounts !== null && (
                <span
                  data-testid="baselines-unusual-count"
                  className="ml-1.5 text-[11.5px] font-normal tabular-nums text-muted-foreground"
                >
                  {unusualCounts.total}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Active panel */}
      <div
        role="tabpanel"
        aria-labelledby={`baselines-tab-${activeTab}`}
        className="min-w-0"
      >
        {activeTab === 'unusual' && supportsContinuous && (
          <UnusualActivityTab
            selectedEpisodeId={urlEpisodeId}
            onSelectedEpisodeChange={handleSelectedEpisodeChange}
            includeShadow={includeShadow}
            onIncludeShadowChange={setIncludeShadow}
            statusFilter={unusualStatus}
            onStatusFilterChange={setUnusualStatus}
            onLoadedCounts={handleUnusualLoadedCounts}
            onOpenDefinitions={() => handleSelectTab('definitions')}
            onOpenControls={() => setControlsOpen(true)}
            onStateChange={handleUnusualStateChange}
          />
        )}
        {activeTab === 'baselines' && supportsContinuous && (
          <BaselinesExplorerTab initialSubject={initialSubject} initialHost={initialHost} />
        )}
        {activeTab === 'definitions' && supportsContinuous && (
          <BaselineDefinitionsTab onStateChange={handleDefinitionsStateChange} />
        )}
        {activeTab === 'rarity' && <PrevalenceContent embedded />}
      </div>

      {supportsContinuous && (
        <BaselinesControlsSheet
          open={controlsOpen}
          onOpenChange={setControlsOpen}
          includeShadow={includeShadow}
          onIncludeShadowChange={setIncludeShadow}
          shadowCount={unusualCounts?.shadowCount ?? null}
          onFilterAutoHandled={() => {
            setUnusualStatus('auto_suppressed');
            if (activeTab !== 'unusual') {
              handleSelectTab('unusual');
            }
            setControlsOpen(false);
          }}
        />
      )}
    </div>
  );
}

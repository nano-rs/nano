// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Globe, Search, Tag, User, X } from 'lucide-react';
import { api } from '@/lib/api';
import type {
  BaselineEntityKind,
  BaselineEntityTag,
  BaselineEntityTier,
  EntityBaselineSummary,
  HostRoutesBaselineSummary,
  RouteBaselineView,
} from '@/lib/api/baselines';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import {
  PRIVILEGED_BUDGET_CAP,
  decodeMethodMask,
  formatMetric,
  formatPct,
  humanRelationLabel,
  isLowCoverage,
  normalizeCoverage,
} from './helpers';

type ExplorerMode = 'entity' | 'routes';

interface BaselinesExplorerTabProps {
  initialSubject?: string;
  initialHost?: string;
}

const EXPLORER_ENTITY_KIND_OPTIONS: Array<{ value: BaselineEntityKind; label: string }> = [
  { value: 'host', label: 'Host' },
  { value: 'user', label: 'User' },
  { value: 'service', label: 'Service account' },
  { value: 'principal', label: 'Cloud principal' },
  { value: 'ip', label: 'IP' },
  { value: 'domain', label: 'Domain' },
  { value: 'app', label: 'App' },
];

function normalizeKnownEntityKind(raw: string | null | undefined): BaselineEntityKind | '' {
  switch ((raw ?? '').trim().toLowerCase()) {
    case 'host':
    case 'hostname':
    case 'device':
      return 'host';
    case 'user':
    case 'account':
      return 'user';
    case 'service':
    case 'service_account':
      return 'service';
    case 'principal':
    case 'cloud_principal':
    case 'iam_role':
      return 'principal';
    case 'ip':
    case 'src_ip':
    case 'dst_ip':
      return 'ip';
    case 'domain':
      return 'domain';
    case 'app':
      return 'app';
    default:
      return '';
  }
}

function tierDisplayLabel(tier: string | null | undefined): string {
  switch ((tier ?? '').toLowerCase()) {
    case 'tier0':
      return 'Tier-0';
    case 'tier1':
      return 'Tier-1';
    default:
      return 'Standard';
  }
}

function EntityTagDialog({
  open,
  onOpenChange,
  subject,
  existingTag,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  subject: string;
  existingTag: BaselineEntityTag | null;
}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const kindId = useId();
  const kindErrorId = useId();
  const tierId = useId();
  const cohortId = useId();
  const notesId = useId();
  const kindSelectRef = useRef<HTMLButtonElement>(null);

  const [entityKind, setEntityKind] = useState<BaselineEntityKind | ''>('');
  const [kindError, setKindError] = useState<string | null>(null);
  const [tier, setTier] = useState<BaselineEntityTier>('standard');
  const [cohort, setCohort] = useState('');
  const [notes, setNotes] = useState('');

  useEffect(() => {
    if (!open) return;
    setEntityKind(normalizeKnownEntityKind(existingTag?.entityKind));
    setKindError(null);
    const initialTier =
      existingTag?.tier === 'tier0' || existingTag?.tier === 'tier1'
        ? existingTag.tier
        : 'standard';
    setTier(initialTier);
    setCohort(existingTag?.cohort ?? '');
    setNotes(existingTag?.notes ?? '');
  }, [open, existingTag]);

  const upsertMutation = useMutation({
    mutationFn: () => {
      const trimmedCohort = cohort.trim();
      const trimmedNotes = notes.trim();
      const clearingCohort = !trimmedCohort && Boolean(existingTag?.cohort);
      const clearingNotes = !trimmedNotes && Boolean(existingTag?.notes);
      return api.baselines.upsertEntityTag({
        entityKind: entityKind as BaselineEntityKind,
        entityValue: subject,
        tier,
        ...(trimmedCohort
          ? { cohort: trimmedCohort }
          : clearingCohort
            ? { cohort: '', clearCohort: true }
            : {}),
        ...(trimmedNotes ? { notes: trimmedNotes } : clearingNotes ? { notes: '' } : {}),
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'entity-tags'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      toast({
        title: 'Entity tag saved',
        description: `${subject} (${entityKind}) tagged as ${tierDisplayLabel(tier)}.`,
      });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({
        title: 'Could not save entity tag',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md gap-3 p-5" data-testid="entity-tag-dialog">
        <DialogHeader>
          <DialogTitle>Tag entity</DialogTitle>
          <DialogDescription>
            Confirm the entity kind, criticality tier, and behavioral cohort for{' '}
            <span className="font-mono text-foreground">{subject}</span>.
          </DialogDescription>
        </DialogHeader>
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (!entityKind) {
              setKindError('Select an entity kind before saving.');
              kindSelectRef.current?.focus();
              return;
            }
            setKindError(null);
            upsertMutation.mutate();
          }}
          className="flex flex-col gap-3"
        >
          <div className="flex flex-col gap-1">
            <label htmlFor={kindId} className="text-[11.5px] font-medium text-foreground">
              Entity Kind <span aria-hidden="true" className="text-destructive">*</span>
            </label>
            <Select
              name="entityKind"
              required
              value={entityKind}
              onValueChange={(v) => {
                setEntityKind(v as BaselineEntityKind);
                if (kindError) setKindError(null);
              }}
            >
              <SelectTrigger
                ref={kindSelectRef}
                id={kindId}
                data-testid="entity-tag-kind-select"
                aria-invalid={Boolean(kindError)}
                aria-describedby={kindError ? kindErrorId : undefined}
                className={cn(
                  'h-8 bg-background px-2.5 text-[12px] data-[placeholder]:text-muted-foreground',
                  kindError ? 'border-destructive' : 'border-border',
                )}
              >
                <SelectValue placeholder="Select entity kind..." />
              </SelectTrigger>
              <SelectContent>
                {EXPLORER_ENTITY_KIND_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {kindError && (
              <p
                id={kindErrorId}
                role="alert"
                data-testid="entity-tag-kind-error"
                className="text-[11px] text-destructive"
              >
                {kindError}
              </p>
            )}
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor={tierId} className="text-[11.5px] font-medium text-foreground">
              Tier
            </label>
            <Select
              name="tier"
              value={tier}
              onValueChange={(v) => setTier(v as BaselineEntityTier)}
            >
              <SelectTrigger
                id={tierId}
                className="h-8 bg-background px-2.5 text-[12px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="tier0">Tier-0 (crown jewel)</SelectItem>
                <SelectItem value="tier1">Tier-1 (elevated)</SelectItem>
                <SelectItem value="standard">Standard</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor={cohortId} className="text-[11.5px] font-medium text-foreground">
              Cohort
            </label>
            <input
              id={cohortId}
              name="cohort"
              type="text"
              value={cohort}
              onChange={(e) => setCohort(e.target.value)}
              placeholder="e.g. domain-controllers, payments-prod, ci-runners"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              className="h-8 rounded-md border border-border bg-background px-2.5 font-mono text-[12px] text-foreground outline-none placeholder:font-sans placeholder:text-muted-foreground focus:border-primary/50"
            />
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor={notesId} className="text-[11.5px] font-medium text-foreground">
              Notes
            </label>
            <textarea
              id={notesId}
              name="notes"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Optional ownership or escalation context"
              className="rounded-md border border-border bg-background px-2.5 py-1.5 text-[12px] text-foreground outline-none placeholder:text-muted-foreground focus:border-primary/50"
            />
          </div>
          <DialogFooter className="mt-1">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={upsertMutation.isPending}
              className="h-7 text-[11.5px]"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={upsertMutation.isPending}
              data-testid="entity-tag-save-btn"
              className="h-7 text-[11.5px]"
            >
              {upsertMutation.isPending && <LoadingIcon className="h-3 w-3" />}
              Save tag
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function EntityBaselineResults({
  data,
  entityTag,
}: {
  data: EntityBaselineSummary;
  entityTag: BaselineEntityTag | null;
}) {
  const [tagDialogOpen, setTagDialogOpen] = useState(false);
  const currentTier = entityTag?.tier ?? 'standard';
  const currentCohort = entityTag?.cohort ?? null;
  const normalizedCov = normalizeCoverage(data.coverage, data.active_days);
  const showLowCovNotice = isLowCoverage(data.coverage, data.active_days);

  return (
    <div className="flex flex-col gap-4" data-testid="entity-baseline-results">
      {showLowCovNotice && (
        <div
          role="status"
          data-testid={`coverage-banner-${normalizedCov}`}
          className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.05] px-3 py-1.5 text-[12px] text-amber-800 dark:text-amber-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
          <span>
            {normalizedCov === 'none'
              ? `No prior baseline history for ${data.subject}. Absence of history is unknown, not confirmed anomaly evidence.`
              : `Thin baseline history (${data.active_days} active ${data.active_days === 1 ? 'day' : 'days'}). Novelty is weak evidence until habitual activity matures.`}
          </span>
        </div>
      )}

      {/* Calm entity header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-4 gap-y-1">
          <h2 className="text-[15px] font-semibold text-foreground">{data.subject}</h2>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
            <span className="tabular-nums">{data.active_days}d baseline</span>
            <span className="tabular-nums">
              {data.normal_behaviors.length} behavior{data.normal_behaviors.length === 1 ? '' : 's'}
            </span>
            <span
              data-testid="entity-tier-badge"
              className={cn(
                currentTier === 'tier0'
                  ? 'font-medium text-destructive'
                  : currentTier === 'tier1'
                    ? 'font-medium text-amber-600 dark:text-amber-400'
                    : 'text-muted-foreground',
              )}
            >
              {tierDisplayLabel(currentTier)}
            </span>
            {entityTag?.entityKind && (
              <span data-testid="entity-kind-badge" className="font-mono text-[11.5px]">
                {entityTag.entityKind}
              </span>
            )}
            {currentCohort && (
              <span data-testid="entity-cohort-badge" className="font-mono text-[11.5px]">
                {currentCohort}
              </span>
            )}
            {data.privileged_budget_saturated && (
              <span className="font-medium text-destructive">30d priv budget saturated</span>
            )}
          </div>
        </div>

        <button
          type="button"
          data-testid="entity-tag-btn"
          onClick={() => setTagDialogOpen(true)}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-[12px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground"
        >
          <Tag className="h-3.5 w-3.5" strokeWidth={1.5} />
          Tag entity
        </button>
      </div>

      <EntityTagDialog
        open={tagDialogOpen}
        onOpenChange={setTagDialogOpen}
        subject={data.subject}
        existingTag={entityTag}
      />

      {/* Horizontal hairline stat strip */}
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-y border-border/60 py-2.5 text-[12px]">
        <div className="flex items-baseline gap-2">
          <span className="text-muted-foreground">Events</span>
          <span className="font-mono tabular-nums text-foreground">
            {data.total_events.toLocaleString()}
          </span>
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-muted-foreground">28d novelty</span>
          <span className="font-mono tabular-nums text-foreground">
            {formatPct(data.novelty_rate_28d)}
          </span>
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-muted-foreground">30d priv budget</span>
          <span
            className={cn(
              'font-mono tabular-nums',
              data.privileged_budget_saturated || data.privileged_budget_30d >= 48
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-foreground',
            )}
          >
            {data.privileged_budget_30d} / {PRIVILEGED_BUDGET_CAP}
          </span>
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-muted-foreground">Volume median</span>
          <span className="font-mono tabular-nums text-foreground">
            {formatMetric(data.volume_median_log_q)}
          </span>
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-muted-foreground">Volume MAD</span>
          <span className="font-mono tabular-nums text-foreground">
            {formatMetric(data.volume_mad_log_q)}
          </span>
        </div>
        {data.contributing_sources.length > 0 && (
          <div className="flex items-baseline gap-2">
            <span className="text-muted-foreground">Sources</span>
            <span className="font-mono text-[11.5px] text-foreground">
              {data.contributing_sources.join(', ')}
            </span>
          </div>
        )}
      </div>

      {/* Open 5-column behaviors table */}
      {data.normal_behaviors.length === 0 ? (
        <div className="px-4 py-12 text-center text-[12.5px] text-muted-foreground">
          No habitual behaviors recorded yet for {data.subject}.
        </div>
      ) : (
        <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Entity normal behaviors">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-border/70 text-[11.5px] font-normal text-muted-foreground">
                <th className="py-2.5 pl-2 pr-3 font-normal">Behavior</th>
                <th className="px-3 py-2.5 font-normal">Observed value</th>
                <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">
                  Active days
                </th>
                <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">Events</th>
                <th className="py-2.5 pl-3 pr-2 text-right font-normal">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50 border-b border-border/50">
              {data.normal_behaviors.map((edge, idx) => (
                <tr
                  key={`${edge.relation}-${edge.object}-${idx}`}
                  className="transition-colors hover:bg-foreground/[0.03]"
                >
                  <td
                    className="whitespace-nowrap py-3 pl-2 pr-3 text-[13px] font-medium text-foreground"
                    title={edge.relation}
                  >
                    {humanRelationLabel(edge.relation)}
                  </td>
                  <td
                    className="max-w-[380px] truncate px-3 py-3 font-mono text-[12px] text-foreground/85"
                    title={edge.object}
                  >
                    {edge.object}
                  </td>
                  <td
                    className="whitespace-nowrap px-3 py-3 text-right font-mono text-[12px] tabular-nums text-foreground"
                    title={`${edge.active_blocks} active 6h blocks`}
                  >
                    {edge.active_days}d
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-[12px] tabular-nums text-muted-foreground">
                    {edge.count.toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap py-3 pl-3 pr-2 text-right text-[12.5px]">
                    {edge.unreviewed_days > 0 ? (
                      <span
                        title="Unreviewed privileged or recent days (never auto-aged into trusted)"
                        className="text-amber-600 dark:text-amber-400"
                      >
                        Unreviewed ({edge.unreviewed_days}d)
                      </span>
                    ) : (
                      <span className="text-muted-foreground">Habitual</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function RouteInspectorCard({
  route,
  onClose,
}: {
  route: RouteBaselineView;
  onClose: () => void;
}) {
  const methods = decodeMethodMask(route.method_mask);
  return (
    <aside
      aria-label={`Route details for ${route.route_template}`}
      data-testid="route-inspector-card"
      className="w-full shrink-0 rounded-lg border border-border bg-card/70 p-4 lg:w-[310px] xl:w-[340px]"
    >
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-3">
        <h3
          className="min-w-0 break-all font-mono text-[13px] font-semibold leading-snug text-foreground"
          title={route.route_template}
        >
          {route.route_template}
        </h3>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close route details"
          data-testid="route-inspector-close"
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>

      <dl className="mt-3 grid grid-cols-[112px_1fr] gap-y-2 text-[12px]">
        <dt className="text-muted-foreground">State</dt>
        <dd className="text-foreground">{route.admitted ? 'Admitted' : 'Shadow'}</dd>

        <dt className="text-muted-foreground">Methods</dt>
        <dd className="font-mono text-[11.5px] text-foreground">
          {methods.length > 0 ? methods.join(', ') : '-'}
        </dd>

        <dt className="text-muted-foreground">Requests</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.request_count.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">Clients</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.distinct_clients_est.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">2xx / 4xx / 5xx</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.status_2xx.toLocaleString()} / {route.status_4xx.toLocaleString()} /{' '}
          {route.status_5xx.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">Discarded IDs</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.discarded_id_cardinality_est.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">Catch-all 404s</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.catch_all_404s.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">WAF blocked</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {formatPct(route.waf_blocked_ratio)}
        </dd>

        <dt className="text-muted-foreground">Low bot score</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {route.bot_score_observed > 0 ? formatPct(route.low_bot_score_ratio) : '-'}
        </dd>

        <dt className="text-muted-foreground">EWMA peak</dt>
        <dd className="font-mono tabular-nums text-foreground">
          {formatMetric(route.fast_lane_ewma_peak)}
        </dd>

        <dt className="text-muted-foreground">Query params</dt>
        <dd className="min-w-0 break-words font-mono text-[11.5px] text-foreground">
          {route.query_param_names.length > 0 ? route.query_param_names.join(', ') : 'None'}
        </dd>
      </dl>
    </aside>
  );
}

function HostRoutesResults({ data }: { data: HostRoutesBaselineSummary }) {
  const [selectedRouteTemplate, setSelectedRouteTemplate] = useState<string | null>(null);

  useEffect(() => {
    setSelectedRouteTemplate(null);
  }, [data.host]);

  const selectedRoute = useMemo(
    () =>
      selectedRouteTemplate
        ? data.routes.find((r) => r.route_template === selectedRouteTemplate) ?? null
        : null,
    [data.routes, selectedRouteTemplate],
  );

  return (
    <div className="flex flex-col gap-4" data-testid="host-routes-results">
      {/* Calm host header */}
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h2 className="text-[15px] font-semibold text-foreground">{data.host}</h2>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
            <span className="tabular-nums">
              {data.routes.length} of {data.route_cap} routes
            </span>
            {data.overflow_active && (
              <span className="text-amber-600 dark:text-amber-400">Route cap overflow</span>
            )}
          </div>
        </div>
        {data.spa_catch_all_fingerprint && (
          <span
            data-testid="spa-catch-all-badge"
            title="Detected SPA catch-all 200 fingerprint treated as 404 for scanner hygiene"
            className="text-[12px] text-muted-foreground"
          >
            SPA catch-all:{' '}
            <span className="font-mono text-[11.5px] text-foreground/85">
              {data.spa_catch_all_fingerprint.content_type}
            </span>{' '}
            (bucket {data.spa_catch_all_fingerprint.size_log_bucket})
          </span>
        )}
      </div>

      {data.routes.length === 0 ? (
        <div className="px-4 py-12 text-center text-[12.5px] text-muted-foreground">
          No routes recorded for {data.host}.
        </div>
      ) : (
        <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
          <div className="min-w-0 flex-1">
            <div
              className="overflow-x-auto"
              tabIndex={0}
              role="region"
              aria-label="Host web and API routes"
            >
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-border/70 text-[11.5px] font-normal text-muted-foreground">
                    <th className="py-2.5 pl-2 pr-3 font-normal">Route</th>
                    <th className="px-3 py-2.5 font-normal">Methods</th>
                    <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">
                      Requests
                    </th>
                    <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">
                      Clients
                    </th>
                    <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">Status</th>
                    <th className="py-2.5 pl-3 pr-2 text-right font-normal">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50 border-b border-border/50">
                  {data.routes.map((route) => {
                    const methods = decodeMethodMask(route.method_mask);
                    const isSelected = selectedRouteTemplate === route.route_template;
                    return (
                      <tr
                        key={route.route_template}
                        tabIndex={0}
                        data-testid="host-route-row"
                        data-selected={isSelected ? 'true' : 'false'}
                        onClick={() =>
                          setSelectedRouteTemplate((prev) =>
                            prev === route.route_template ? null : route.route_template,
                          )
                        }
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedRouteTemplate((prev) =>
                              prev === route.route_template ? null : route.route_template,
                            );
                          }
                        }}
                        className={cn(
                          'cursor-pointer transition-colors focus-visible:bg-primary/[0.08] focus-visible:outline-none',
                          isSelected
                            ? 'bg-primary/[0.09] hover:bg-primary/[0.11]'
                            : 'hover:bg-foreground/[0.03]',
                        )}
                      >
                        <td
                          className="max-w-[280px] truncate py-3 pl-2 pr-3 font-mono text-[12.5px] font-medium text-foreground"
                          title={route.route_template}
                        >
                          {route.route_template}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[11.5px] text-muted-foreground">
                          {methods.length > 0 ? methods.join(', ') : '-'}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-[12px] tabular-nums text-foreground">
                          {route.request_count.toLocaleString()}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-[12px] tabular-nums text-muted-foreground">
                          {route.distinct_clients_est.toLocaleString()}
                        </td>
                        <td
                          className="whitespace-nowrap px-3 py-3 text-right font-mono text-[11.5px] tabular-nums text-muted-foreground"
                          title="2xx / 4xx / 5xx responses"
                        >
                          {route.status_2xx.toLocaleString()} / {route.status_4xx.toLocaleString()}{' '}
                          / {route.status_5xx.toLocaleString()}
                        </td>
                        <td className="whitespace-nowrap py-3 pl-3 pr-2 text-right text-[12.5px]">
                          <span
                            className={
                              route.admitted ? 'text-foreground/80' : 'text-muted-foreground'
                            }
                          >
                            {route.admitted ? 'Admitted' : 'Shadow'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="mt-3 flex items-center justify-between px-2 text-[11.5px] text-muted-foreground">
              <span className="tabular-nums">
                {data.routes.length} route{data.routes.length === 1 ? '' : 's'}
              </span>
              <span>Click a route to inspect full telemetry</span>
            </div>
          </div>

          {selectedRoute && (
            <RouteInspectorCard
              route={selectedRoute}
              onClose={() => setSelectedRouteTemplate(null)}
            />
          )}
        </div>
      )}
    </div>
  );
}

export function BaselinesExplorerTab({
  initialSubject = '',
  initialHost = '',
}: BaselinesExplorerTabProps) {
  const [mode, setMode] = useState<ExplorerMode>(() =>
    initialHost && !initialSubject ? 'routes' : 'entity',
  );
  const [subjectInput, setSubjectInput] = useState(initialSubject);
  const [activeSubject, setActiveSubject] = useState(initialSubject.trim());
  const [hostInput, setHostInput] = useState(initialHost);
  const [activeHost, setActiveHost] = useState(initialHost.trim());

  useEffect(() => {
    if (initialSubject) {
      setSubjectInput(initialSubject);
      setActiveSubject(initialSubject.trim());
      setMode('entity');
    }
  }, [initialSubject]);

  useEffect(() => {
    if (initialHost) {
      setHostInput(initialHost);
      setActiveHost(initialHost.trim());
      if (!initialSubject) setMode('routes');
    }
  }, [initialHost, initialSubject]);

  const entityQuery = useQuery({
    queryKey: ['baselines', 'entity', activeSubject],
    queryFn: ({ signal }) => api.baselines.getEntityBaseline(activeSubject, 100, signal),
    enabled: mode === 'entity' && activeSubject.length > 0,
  });

  const entityTagsQuery = useQuery({
    queryKey: ['baselines', 'entity-tags', activeSubject],
    queryFn: ({ signal }) =>
      typeof api.baselines.listEntityTags === 'function'
        ? api.baselines.listEntityTags({ search: activeSubject, limit: 50 }, signal)
        : Promise.resolve({ items: [], total: 0 }),
    enabled: mode === 'entity' && activeSubject.length > 0,
  });

  const matchedEntityTag = useMemo(() => {
    const needle = (entityQuery.data?.subject ?? activeSubject).trim().toLowerCase();
    if (!needle) return null;
    return (
      (entityTagsQuery.data?.items ?? []).find(
        (t) => t.entityValue.trim().toLowerCase() === needle,
      ) ?? null
    );
  }, [entityTagsQuery.data?.items, entityQuery.data?.subject, activeSubject]);

  const routesQuery = useQuery({
    queryKey: ['baselines', 'routes', activeHost],
    queryFn: ({ signal }) => api.baselines.getHostRoutesBaseline(activeHost, signal),
    enabled: mode === 'routes' && activeHost.length > 0,
  });

  const activeInput = mode === 'entity' ? subjectInput : hostInput;

  return (
    <div className="flex flex-col gap-5 pt-4" data-testid="baselines-explorer-tab">
      {/* Single clean toolbar row */}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (mode === 'entity') {
            setActiveSubject(subjectInput.trim());
          } else {
            setActiveHost(hostInput.trim());
          }
        }}
      >
        <Select value={mode} onValueChange={(v) => setMode(v as ExplorerMode)}>
          <SelectTrigger
            aria-label="Baseline explorer mode"
            className="h-8 w-auto min-w-[152px] gap-2 bg-card px-2.5 text-[12px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="entity" className="text-[12px]">
              Entity baseline
            </SelectItem>
            <SelectItem value="routes" className="text-[12px]">
              Web &amp; API routes
            </SelectItem>
          </SelectContent>
        </Select>

        <div className="relative flex h-8 min-w-[220px] max-w-[420px] flex-1 items-center gap-2 rounded-md border border-border bg-card px-2.5 focus-within:border-primary/50">
          <Search className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
          <input
            type="text"
            value={activeInput}
            onChange={(e) =>
              mode === 'entity' ? setSubjectInput(e.target.value) : setHostInput(e.target.value)
            }
            placeholder={
              mode === 'entity'
                ? 'Enter a user, role, host, or IP'
                : 'Enter a host (e.g. api.example.com)'
            }
            aria-label={mode === 'entity' ? 'Entity subject' : 'Host name'}
            className="w-full bg-transparent text-[12px] text-foreground outline-none placeholder:text-muted-foreground"
          />
          {activeInput && (
            <button
              type="button"
              onClick={() => {
                if (mode === 'entity') {
                  setSubjectInput('');
                  setActiveSubject('');
                } else {
                  setHostInput('');
                  setActiveHost('');
                }
              }}
              aria-label="Clear lookup input"
              className="text-muted-foreground hover:text-foreground"
            >
              <X className="h-3 w-3" strokeWidth={1.5} />
            </button>
          )}
        </div>

        <Button
          type="submit"
          size="sm"
          variant="outline"
          disabled={!activeInput.trim()}
          className="h-8 bg-card px-3 text-[12px]"
        >
          Inspect
        </Button>
      </form>

      {/* Results region */}
      {mode === 'entity' ? (
        !activeSubject ? (
          <div className="flex flex-col items-center justify-center py-16 text-center">
            <User className="h-5 w-5 text-muted-foreground/60" strokeWidth={1.5} />
            <p className="mt-2.5 text-[13px] text-muted-foreground">
              Look up a user, role, host, or IP to see its learned baseline behavior.
            </p>
          </div>
        ) : entityQuery.isLoading ? (
          <div className="flex items-center justify-center gap-2 py-16 text-[12px] text-muted-foreground">
            <LoadingIcon className="h-4 w-4" />
            Loading baseline for {activeSubject}...
          </div>
        ) : entityQuery.isError ? (
          <div
            role="alert"
            className="px-4 py-10 text-center text-[12.5px] text-destructive"
          >
            Could not load baseline for {activeSubject}:{' '}
            {entityQuery.error instanceof Error
              ? entityQuery.error.message
              : String(entityQuery.error)}
          </div>
        ) : entityQuery.data ? (
          <EntityBaselineResults data={entityQuery.data} entityTag={matchedEntityTag} />
        ) : null
      ) : !activeHost ? (
        <div className="flex flex-col items-center justify-center py-16 text-center">
          <Globe className="h-5 w-5 text-muted-foreground/60" strokeWidth={1.5} />
          <p className="mt-2.5 text-[13px] text-muted-foreground">
            Look up a host to inspect its learned web and API routes.
          </p>
        </div>
      ) : routesQuery.isLoading ? (
        <div className="flex items-center justify-center gap-2 py-16 text-[12px] text-muted-foreground">
          <LoadingIcon className="h-4 w-4" />
          Loading routes for {activeHost}...
        </div>
      ) : routesQuery.isError ? (
        <div
          role="alert"
          className="px-4 py-10 text-center text-[12.5px] text-destructive"
        >
          Could not load route baselines for {activeHost}:{' '}
          {routesQuery.error instanceof Error
            ? routesQuery.error.message
            : String(routesQuery.error)}
        </div>
      ) : routesQuery.data ? (
        <HostRoutesResults data={routesQuery.data} />
      ) : null}
    </div>
  );
}

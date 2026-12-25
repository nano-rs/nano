// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CloudDownload,
  Copy,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '@/lib/api';
import type {
  BaselineDefinitionItem,
  BaselineDefinitionOrigin,
  BaselineDefinitionsListResponse,
  RelationPrecisionHealth,
  SyncBaselineDefinitionsResponse,
  UpdateBaselineDefinitionRequest,
} from '@/lib/api/baselines';
import type { BaselinesDefinitionsSnapshot } from '@/pages/baselines/baselinesPivt';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DetailSheet } from '@/components/ui/detail-sheet';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { formatRelativeCompact, formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { BaselineDefinitionFormSheet } from './BaselineDefinitionFormSheet';
import {
  FAMILY_OPTIONS,
  definitionModeLabel,
  definitionOriginLabel,
  familyLabel,
} from './helpers';

type OriginFilter = 'all' | BaselineDefinitionOrigin;
type StateFilter = 'all' | 'enabled' | 'disabled' | 'shadow';

const SOURCE_OPTIONS: Array<{ value: OriginFilter; label: string }> = [
  { value: 'all', label: 'All sources' },
  { value: 'builtin', label: 'Built-in' },
  { value: 'channel', label: 'Pack' },
  { value: 'custom', label: 'Custom' },
];

const STATE_OPTIONS: Array<{ value: StateFilter; label: string }> = [
  { value: 'all', label: 'All states' },
  { value: 'enabled', label: 'Enabled' },
  { value: 'disabled', label: 'Disabled' },
  { value: 'shadow', label: 'Shadow' },
];

function sourceDisplayLabel(origin: BaselineDefinitionOrigin): string {
  switch (origin) {
    case 'builtin':
      return 'Built-in';
    case 'channel':
      return 'Pack';
    case 'custom':
      return 'Custom';
    default:
      return origin;
  }
}

function detectionDisplayLabel(mode: string): string {
  const label = definitionModeLabel(mode);
  return label ? label.charAt(0).toUpperCase() + label.slice(1) : mode;
}

function formatSpecPair(item: BaselineDefinitionItem): string | null {
  const spec = item.spec;
  if (!spec) return null;
  const subj = spec.subject.fields.join(', ');
  if (spec.object && spec.object.fields.length > 0) {
    const obj = spec.object.fields.join(spec.object.join ? ` ${spec.object.join} ` : ', ');
    return `${subj} -> ${obj}`;
  }
  if (spec.metric?.field) {
    return `${subj} -> ${spec.metric.field}`;
  }
  return subj;
}

function DeliveryToggle({
  item,
  disabled,
  onChangeShadow,
}: {
  item: BaselineDefinitionItem;
  disabled: boolean;
  onChangeShadow: (shadow: boolean) => void;
}) {
  return (
    <div
      role="group"
      aria-label={`Delivery mode for ${item.name}`}
      onClick={(e) => e.stopPropagation()}
      className="inline-flex items-center rounded-sm border border-border bg-background p-0.5"
    >
      <button
        type="button"
        disabled={disabled}
        aria-pressed={item.shadow}
        data-testid={`delivery-shadow-${item.slug}`}
        onClick={() => {
          if (!item.shadow) onChangeShadow(true);
        }}
        className={cn(
          'h-5 rounded-[2px] px-2 text-[11px] transition-colors disabled:opacity-50',
          item.shadow
            ? 'bg-muted font-medium text-foreground'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        Shadow
      </button>
      <button
        type="button"
        disabled={disabled}
        aria-pressed={!item.shadow}
        data-testid={`delivery-live-${item.slug}`}
        onClick={() => {
          if (item.shadow) onChangeShadow(false);
        }}
        className={cn(
          'h-5 rounded-[2px] px-2 text-[11px] transition-colors disabled:opacity-50',
          !item.shadow
            ? 'bg-primary/15 font-medium text-primary'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        Live
      </button>
    </div>
  );
}

function EnabledSwitch({
  item,
  disabled,
  testId,
  onToggle,
}: {
  item: BaselineDefinitionItem;
  disabled: boolean;
  testId?: string;
  onToggle: (enabled: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={item.enabled}
      aria-label={`Enable ${item.name}`}
      data-testid={testId ?? `enable-switch-${item.slug}`}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onToggle(!item.enabled);
      }}
      className={cn(
        'relative inline-flex h-[18px] w-8 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50',
        item.enabled ? 'border-primary/60 bg-primary' : 'border-border bg-muted/80',
      )}
    >
      <span
        aria-hidden="true"
        className={cn(
          'pointer-events-none block h-3 w-3 rounded-full bg-background transition-transform',
          item.enabled ? 'translate-x-[15px]' : 'translate-x-[2px]',
        )}
      />
    </button>
  );
}

function DefinitionSummaryCard({
  item,
  relHealth,
  pending,
  onClose,
  onPatch,
  onEdit,
  onDelete,
  onCloneAsCustom,
  onOpenFullSpec,
}: {
  item: BaselineDefinitionItem;
  relHealth: RelationPrecisionHealth | null;
  pending: boolean;
  onClose: () => void;
  onPatch: (slug: string, body: UpdateBaselineDefinitionRequest) => void;
  onEdit: (item: BaselineDefinitionItem) => void;
  onDelete: (item: BaselineDefinitionItem) => void;
  onCloneAsCustom: (item: BaselineDefinitionItem) => void;
  onOpenFullSpec: (item: BaselineDefinitionItem) => void;
}) {
  const canClone = item.origin === 'channel' || item.spec != null;
  const specPair = formatSpecPair(item);
  const precisionPct =
    relHealth && relHealth.ruledTotal > 0 && relHealth.precision != null
      ? Math.round(relHealth.precision * 100)
      : null;

  return (
    <aside
      aria-label={`Baseline details for ${item.name}`}
      data-testid="definition-inspector-card"
      className="w-full shrink-0 rounded-lg border border-border bg-card/70 p-4 lg:w-[310px] xl:w-[340px]"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-3">
        <h2 className="min-w-0 text-[15px] font-semibold leading-snug text-foreground">
          {item.name}
        </h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close baseline details"
          data-testid="definition-inspector-close"
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>

      {/* Short description */}
      {item.description && (
        <p className="mt-3 text-[12px] leading-relaxed text-muted-foreground">
          {item.description}
        </p>
      )}

      {/* Key-value facts */}
      <dl className="mt-4 grid grid-cols-[96px_1fr] items-center gap-y-2.5 text-[12px]">
        <dt className="text-muted-foreground">Slug</dt>
        <dd className="min-w-0 break-all font-mono text-[11.5px] text-foreground">{item.slug}</dd>

        <dt className="text-muted-foreground">Source</dt>
        <dd className="text-foreground">
          {sourceDisplayLabel(item.origin)}
          {item.origin === 'channel' && item.channelId ? (
            <span className="ml-1.5 font-mono text-[11px] text-muted-foreground">
              {item.channelId}
            </span>
          ) : null}
        </dd>

        <dt className="text-muted-foreground">Family</dt>
        <dd className="text-foreground">{familyLabel(item.family)}</dd>

        <dt className="text-muted-foreground">Detection</dt>
        <dd className="text-foreground">{detectionDisplayLabel(item.mode)}</dd>

        <dt className="text-muted-foreground">Delivery</dt>
        <dd>
          <DeliveryToggle
            item={item}
            disabled={pending}
            onChangeShadow={(shadow) => onPatch(item.slug, { shadow })}
          />
        </dd>

        <dt className="text-muted-foreground">Enabled</dt>
        <dd className="flex items-center gap-2">
          <EnabledSwitch
            item={item}
            disabled={pending}
            testId={`inspector-enable-switch-${item.slug}`}
            onToggle={(enabled) => onPatch(item.slug, { enabled })}
          />
          <span className="text-[12px] text-muted-foreground">
            {item.enabled ? 'On' : 'Off'}
          </span>
        </dd>

        {item.privileged && (
          <>
            <dt className="text-muted-foreground">Lane</dt>
            <dd className="text-foreground">Privileged</dd>
          </>
        )}

        {relHealth && relHealth.ruledTotal > 0 && (
          <>
            <dt className="text-muted-foreground">30d precision</dt>
            <dd className="flex flex-wrap items-center gap-2">
              <span
                data-testid={`definition-precision-${item.slug}`}
                className={cn(
                  'font-mono text-[11.5px] tabular-nums',
                  relHealth.noisy
                    ? 'font-medium text-amber-600 dark:text-amber-400'
                    : 'text-foreground',
                )}
              >
                {relHealth.confirmed}/{relHealth.ruledTotal} ({precisionPct ?? 0}%)
              </span>
              {relHealth.noisy && (
                <span
                  data-testid={`definition-noisy-${item.slug}`}
                  className="text-[11px] text-amber-600 dark:text-amber-400"
                >
                  noisy
                </span>
              )}
              {(relHealth.recommendedShadowDemotion ?? relHealth.noisy) && !item.shadow && (
                <button
                  type="button"
                  disabled={pending}
                  data-testid={`definition-move-shadow-${item.slug}`}
                  onClick={() => onPatch(item.slug, { shadow: true })}
                  className="text-[11.5px] font-medium text-foreground underline underline-offset-2 hover:text-primary disabled:opacity-50"
                >
                  Move to shadow
                </button>
              )}
            </dd>
          </>
        )}

        {item.spec && (
          <>
            <dt className="text-muted-foreground">Match</dt>
            <dd className="min-w-0 break-all font-mono text-[11.5px] text-foreground">
              class_uid {item.spec.match.class_uids.join(', ')}
            </dd>
          </>
        )}

        {specPair && (
          <>
            <dt className="self-start text-muted-foreground">Pair</dt>
            <dd className="min-w-0 break-all font-mono text-[11.5px] text-foreground">
              {specPair}
            </dd>
          </>
        )}
      </dl>

      {/* Actions footer */}
      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border/60 pt-3">
        {item.origin === 'custom' ? (
          <>
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid={`edit-definition-${item.slug}`}
              onClick={() => onEdit(item)}
              className="h-8 flex-1 text-[12px]"
            >
              <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
              Edit
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid={`delete-definition-${item.slug}`}
              onClick={() => onDelete(item)}
              className="h-8 text-[12px] text-muted-foreground hover:text-destructive"
            >
              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
              Delete
            </Button>
          </>
        ) : (
          <>
            {canClone && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                data-testid="inspector-clone-as-custom-btn"
                onClick={() => onCloneAsCustom(item)}
                className="h-8 flex-1 text-[12px]"
              >
                <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                Clone as custom
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid={`inspect-definition-${item.slug}`}
              onClick={() => onOpenFullSpec(item)}
              className={cn('h-8 text-[12px]', !canClone && 'w-full')}
            >
              Full spec
            </Button>
          </>
        )}
      </div>
    </aside>
  );
}

function DefinitionInspectSheet({
  item,
  open,
  onOpenChange,
  pending,
  onPatch,
  onCloneAsCustom,
}: {
  item: BaselineDefinitionItem | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  pending: boolean;
  onPatch: (slug: string, body: UpdateBaselineDefinitionRequest) => void;
  onCloneAsCustom: (item: BaselineDefinitionItem) => void;
}) {
  const canClone = item != null && (item.origin === 'channel' || item.spec != null);

  return (
    <DetailSheet
      open={open && item != null}
      onOpenChange={onOpenChange}
      size="md"
      breadcrumb={['Detect', 'Baselines', 'Definitions']}
      icon={<SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />}
      title={item?.name ?? ''}
      description={item?.description || undefined}
      meta={
        item ? (
          <>
            <span>{item.slug}</span>
            <span>{definitionOriginLabel(item.origin)}</span>
            <span>{familyLabel(item.family)}</span>
            <span>{definitionModeLabel(item.mode)}</span>
            <span>v{item.version}</span>
            {item.channelId && <span>{item.channelId}</span>}
          </>
        ) : undefined
      }
      footer={
        item ? (
          <>
            {canClone && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                data-testid="clone-as-custom-btn"
                onClick={() => onCloneAsCustom(item)}
                className="mr-auto h-7 text-[11.5px]"
              >
                <Copy className="h-3 w-3" strokeWidth={1.5} />
                Clone as custom
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => onOpenChange(false)}
              className="h-7 text-[11.5px]"
            >
              Close
            </Button>
          </>
        ) : undefined
      }
      data-testid="baseline-definition-detail-sheet"
    >
      {item && (
        <div className="space-y-4">
          {/* Quick live toggles */}
          <div className="rounded-md border border-border bg-background/50 p-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <EnabledSwitch
                  item={item}
                  disabled={pending}
                  testId={`sheet-enable-switch-${item.slug}`}
                  onToggle={(enabled) => onPatch(item.slug, { enabled })}
                />
                <span className="text-[12px] font-medium text-foreground">
                  {item.enabled ? 'Enabled' : 'Disabled'}
                </span>
              </div>
              <DeliveryToggle
                item={item}
                disabled={pending}
                onChangeShadow={(shadow) => onPatch(item.slug, { shadow })}
              />
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
              <span>
                Defaults: {item.defaultEnabled ? 'enabled' : 'disabled'},{' '}
                {item.defaultShadow ? 'shadow' : 'live'}
              </span>
              {item.privileged && <span>Privileged lane</span>}
              <span title={formatUTCCompact(item.updatedAt)}>
                Updated {formatRelativeCompact(item.updatedAt)}
              </span>
            </div>
          </div>

          {/* Spec breakdown */}
          {item.spec ? (
            <div className="space-y-3">
              <div className="rounded-md border border-border bg-background/40 p-3">
                <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">
                  Event match
                </div>
                <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 font-mono text-[11px]">
                  <dt className="text-muted-foreground">class_uids</dt>
                  <dd className="text-foreground">{item.spec.match.class_uids.join(', ')}</dd>
                  {item.spec.match.source_types && item.spec.match.source_types.length > 0 && (
                    <>
                      <dt className="text-muted-foreground">source_types</dt>
                      <dd className="text-foreground">{item.spec.match.source_types.join(', ')}</dd>
                    </>
                  )}
                  {item.spec.match.where && item.spec.match.where.length > 0 && (
                    <>
                      <dt className="text-muted-foreground">where</dt>
                      <dd className="space-y-0.5 text-foreground">
                        {item.spec.match.where.map((w, idx) => (
                          <div key={`${w.field}-${w.op}-${idx}`}>
                            {w.field} {w.op}
                            {w.values?.length
                              ? ` [${w.values.join(', ')}]`
                              : w.value != null
                                ? ` "${w.value}"`
                                : ''}
                          </div>
                        ))}
                      </dd>
                    </>
                  )}
                </dl>
              </div>

              <div className="rounded-md border border-border bg-background/40 p-3">
                <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">
                  Baseline pair
                </div>
                <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 font-mono text-[11px]">
                  <dt className="text-muted-foreground">subject</dt>
                  <dd className="text-foreground">
                    {item.spec.subject.fields.join(', ')}
                    {item.spec.subject.kind ? ` (${item.spec.subject.kind})` : ''}
                    {item.spec.subject.normalizer ? `, ${item.spec.subject.normalizer}` : ''}
                  </dd>
                  {item.spec.object && (
                    <>
                      <dt className="text-muted-foreground">object</dt>
                      <dd className="text-foreground">
                        {item.spec.object.fields.join(
                          item.spec.object.join ? ` ${item.spec.object.join} ` : ', ',
                        )}
                        {item.spec.object.normalizer ? `, ${item.spec.object.normalizer}` : ''}
                      </dd>
                    </>
                  )}
                  {item.spec.metric && (
                    <>
                      <dt className="text-muted-foreground">metric</dt>
                      <dd className="text-foreground">{item.spec.metric.field}</dd>
                    </>
                  )}
                </dl>
              </div>

              {(item.spec.thresholds || item.spec.limits) && (
                <div className="rounded-md border border-border bg-background/40 p-3">
                  <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">
                    Thresholds &amp; limits
                  </div>
                  <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1 font-mono text-[11px]">
                    {item.spec.thresholds?.min_active_days != null && (
                      <>
                        <dt className="text-muted-foreground">min_active_days</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.thresholds.min_active_days}
                        </dd>
                      </>
                    )}
                    {item.spec.thresholds?.surprise_floor_bits != null && (
                      <>
                        <dt className="text-muted-foreground">surprise_floor_bits</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.thresholds.surprise_floor_bits}
                        </dd>
                      </>
                    )}
                    {item.spec.thresholds?.fanout_threshold != null && (
                      <>
                        <dt className="text-muted-foreground">fanout_threshold</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.thresholds.fanout_threshold}
                        </dd>
                      </>
                    )}
                    {item.spec.thresholds?.burst_multiplier != null && (
                      <>
                        <dt className="text-muted-foreground">burst_multiplier</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.thresholds.burst_multiplier}x
                        </dd>
                      </>
                    )}
                    {item.spec.thresholds?.burst_floor != null && (
                      <>
                        <dt className="text-muted-foreground">burst_floor</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.thresholds.burst_floor}
                        </dd>
                      </>
                    )}
                    {item.spec.thresholds?.fleet_common_damping != null && (
                      <>
                        <dt className="text-muted-foreground">fleet_common_damping</dt>
                        <dd className="text-foreground">
                          {item.spec.thresholds.fleet_common_damping ? 'true' : 'false'}
                        </dd>
                      </>
                    )}
                    {item.spec.limits?.max_edges_per_tenant != null && (
                      <>
                        <dt className="text-muted-foreground">max_edges_per_tenant</dt>
                        <dd className="tabular-nums text-foreground">
                          {item.spec.limits.max_edges_per_tenant.toLocaleString()}
                        </dd>
                      </>
                    )}
                  </dl>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-md border border-border bg-background/40 px-3 py-2.5 text-[12px] leading-relaxed text-muted-foreground">
              Built-in native lane executed directly by the nano/spool behavior ledger. Use the
              controls above to enable, disable, or hold this lane in shadow soak mode without
              redeploying.
            </div>
          )}
        </div>
      )}
    </DetailSheet>
  );
}

function recomputeSummary(
  prev: BaselineDefinitionsListResponse,
  updated: BaselineDefinitionItem,
): BaselineDefinitionsListResponse {
  const items = prev.items.map((it) => (it.slug === updated.slug ? updated : it));
  return {
    ...prev,
    items,
    enabledCount: items.filter((it) => it.enabled).length,
    shadowCount: items.filter((it) => it.shadow).length,
    builtinCount: items.filter((it) => it.origin === 'builtin').length,
    channelCount: items.filter((it) => it.origin === 'channel').length,
    customCount: items.filter((it) => it.origin === 'custom').length,
  };
}

interface BaselineDefinitionsTabProps {
  /** Optional read-only state snapshot callback for pivt page awareness. */
  onStateChange?: (snapshot: BaselinesDefinitionsSnapshot) => void;
}

export function BaselineDefinitionsTab({ onStateChange }: BaselineDefinitionsTabProps = {}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [originFilter, setOriginFilter] = useState<OriginFilter>('all');
  const [familyFilter, setFamilyFilter] = useState<string>('all');
  const [stateFilter, setStateFilter] = useState<StateFilter>('all');
  const [searchInput, setSearchInput] = useState('');

  const [pendingSlugs, setPendingSlugs] = useState<Record<string, number>>({});
  const [syncResult, setSyncResult] = useState<SyncBaselineDefinitionsResponse | null>(null);
  const [showPushWarnings, setShowPushWarnings] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);

  const [selectedSlug, setSelectedSlug] = useState<string | null>(null);
  const [detailSheetSlug, setDetailSheetSlug] = useState<string | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<BaselineDefinitionItem | null>(null);
  const [cloneSource, setCloneSource] = useState<BaselineDefinitionItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<BaselineDefinitionItem | null>(null);

  const definitionsQuery = useQuery({
    queryKey: ['baselines', 'definitions'],
    queryFn: ({ signal }) => api.baselines.listDefinitions(undefined, signal),
    placeholderData: (prev) => prev,
  });

  const healthQuery = useQuery({
    queryKey: ['baselines', 'health', 30],
    queryFn: ({ signal }) =>
      typeof api.baselines.getHealth === 'function'
        ? api.baselines.getHealth(30, signal)
        : Promise.resolve(null),
    staleTime: 60_000,
  });

  const health = healthQuery.data ?? null;
  const relationHealthMap = useMemo(() => {
    const map = new Map<string, RelationPrecisionHealth>();
    for (const rel of health?.byRelation ?? []) {
      map.set(rel.relation, rel);
      if (rel.relation.startsWith('custom.')) {
        map.set(rel.relation.slice('custom.'.length), rel);
      }
    }
    return map;
  }, [health?.byRelation]);

  const data = definitionsQuery.data;
  const items = useMemo(() => data?.items ?? [], [data?.items]);

  const filteredItems = useMemo(() => {
    const q = searchInput.trim().toLowerCase();
    return items.filter((item) => {
      if (originFilter !== 'all' && item.origin !== originFilter) return false;
      if (familyFilter !== 'all' && item.family !== familyFilter) return false;
      if (stateFilter === 'enabled' && !item.enabled) return false;
      if (stateFilter === 'disabled' && item.enabled) return false;
      if (stateFilter === 'shadow' && !item.shadow) return false;
      if (q) {
        const hay = `${item.name} ${item.slug} ${item.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, originFilter, familyFilter, stateFilter, searchInput]);

  const hasActiveFilters =
    originFilter !== 'all' ||
    familyFilter !== 'all' ||
    stateFilter !== 'all' ||
    searchInput.trim().length > 0;

  const selectedItem = useMemo(
    () => (selectedSlug ? items.find((it) => it.slug === selectedSlug) ?? null : null),
    [items, selectedSlug],
  );

  const detailSheetItem = useMemo(
    () => (detailSheetSlug ? items.find((it) => it.slug === detailSheetSlug) ?? null : null),
    [items, detailSheetSlug],
  );

  useEffect(() => {
    if (!onStateChange) return;
    onStateChange({
      filters: {
        origin: originFilter,
        family: familyFilter,
        state: stateFilter,
        search: searchInput.trim(),
      },
      definitions: filteredItems,
      allDefinitions: items,
      counts: {
        total: data?.total ?? items.length,
        enabled: data?.enabledCount ?? items.filter((i) => i.enabled).length,
        shadow: data?.shadowCount ?? items.filter((i) => i.shadow).length,
        builtin: data?.builtinCount ?? items.filter((i) => i.origin === 'builtin').length,
        pack: data?.channelCount ?? items.filter((i) => i.origin === 'channel').length,
        custom: data?.customCount ?? items.filter((i) => i.origin === 'custom').length,
      },
      selectedDefinition: editingItem ?? detailSheetItem ?? selectedItem,
      isEditingFormOpen: formOpen,
      health,
    });
  }, [
    onStateChange,
    originFilter,
    familyFilter,
    stateFilter,
    searchInput,
    filteredItems,
    items,
    data?.total,
    data?.enabledCount,
    data?.shadowCount,
    data?.builtinCount,
    data?.channelCount,
    data?.customCount,
    editingItem,
    detailSheetItem,
    selectedItem,
    formOpen,
    health,
  ]);

  const patchMutation = useMutation({
    mutationFn: ({ slug, body }: { slug: string; body: UpdateBaselineDefinitionRequest }) =>
      api.baselines.updateDefinition(slug, body),
    onMutate: ({ slug }) => {
      setPendingSlugs((prev) => ({ ...prev, [slug]: (prev[slug] ?? 0) + 1 }));
    },
    onSuccess: (updated) => {
      queryClient.setQueryData<BaselineDefinitionsListResponse | undefined>(
        ['baselines', 'definitions'],
        (prev) => (prev ? recomputeSummary(prev, updated) : prev),
      );
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
    },
    onError: (err, { slug }) => {
      toast({
        title: `Failed to update ${slug}`,
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
    onSettled: (_data, _err, { slug }) => {
      setPendingSlugs((prev) => {
        const nextCount = (prev[slug] ?? 1) - 1;
        if (nextCount <= 0) {
          const rest = { ...prev };
          delete rest[slug];
          return rest;
        }
        return { ...prev, [slug]: nextCount };
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (slug: string) => api.baselines.deleteDefinition(slug),
    onSuccess: (_res, slug) => {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
      toast({
        title: `Deleted ${slug}`,
        description: 'Custom baseline definition removed from nano/spool.',
      });
      if (selectedSlug === slug) setSelectedSlug(null);
      setDeleteTarget(null);
    },
    onError: (err, slug) => {
      toast({
        title: `Could not delete ${slug}`,
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const syncMutation = useMutation({
    mutationFn: () => api.baselines.syncDefinitions(),
    onMutate: () => {
      setSyncError(null);
      setShowPushWarnings(false);
    },
    onSuccess: (res) => {
      setSyncResult(res);
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
      toast({
        title: `Synced ${res.channelId}`,
        description: `${res.added} added, ${res.updated} updated, ${res.pushedEndpoints} endpoint${res.pushedEndpoints === 1 ? '' : 's'} pushed`,
      });
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : String(err);
      setSyncError(msg);
      toast({
        title: 'Pack sync failed',
        description: msg,
        variant: 'destructive',
      });
    },
  });

  const handlePatch = (slug: string, body: UpdateBaselineDefinitionRequest) => {
    patchMutation.mutate({ slug, body });
  };

  const openCreateForm = () => {
    setEditingItem(null);
    setCloneSource(null);
    setFormOpen(true);
  };

  const openEditForm = (item: BaselineDefinitionItem) => {
    setCloneSource(null);
    setEditingItem(item);
    setFormOpen(true);
  };

  const openCloneForm = (item: BaselineDefinitionItem) => {
    setDetailSheetSlug(null);
    setEditingItem(null);
    setCloneSource(item);
    setFormOpen(true);
  };

  const handleRowSelect = (item: BaselineDefinitionItem) => {
    setSelectedSlug((prev) => (prev === item.slug ? null : item.slug));
  };

  const channelStatus = data?.channelStatus;
  const channelName = channelStatus?.channelId ?? 'baselines.main';

  const selectedRelHealth = selectedItem
    ? (relationHealthMap.get(selectedItem.slug) ??
      relationHealthMap.get(`custom.${selectedItem.slug}`) ??
      null)
    : null;

  return (
    <div className="flex flex-col gap-4 pt-4" data-testid="baselines-definitions-tab">
      {/* Single calm toolbar row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          {/* Search */}
          <div className="relative flex h-8 w-full min-w-[180px] max-w-[280px] items-center gap-2 rounded-md border border-border bg-card px-2.5 focus-within:border-primary/50">
            <Search className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Filter definitions"
              aria-label="Search baseline definitions"
              className="w-full bg-transparent text-[12px] text-foreground outline-none placeholder:text-muted-foreground"
            />
            {searchInput && (
              <button
                type="button"
                onClick={() => setSearchInput('')}
                aria-label="Clear definitions search"
                className="text-muted-foreground hover:text-foreground"
              >
                <X className="h-3 w-3" strokeWidth={1.5} />
              </button>
            )}
          </div>

          {/* Source select */}
          <Select
            value={originFilter}
            onValueChange={(v) => setOriginFilter(v as OriginFilter)}
          >
            <SelectTrigger
              aria-label="Definition source filter"
              className="h-8 w-auto min-w-[116px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {SOURCE_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {/* Family select */}
          <Select value={familyFilter} onValueChange={setFamilyFilter}>
            <SelectTrigger
              aria-label="Definition family filter"
              className="h-8 w-auto min-w-[120px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {FAMILY_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {/* State select */}
          <Select
            value={stateFilter}
            onValueChange={(v) => setStateFilter(v as StateFilter)}
          >
            <SelectTrigger
              aria-label="Definition state filter"
              className="h-8 w-auto min-w-[110px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {STATE_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {/* Right actions */}
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            disabled={syncMutation.isPending}
            data-testid="sync-baseline-packs-btn"
            onClick={() => syncMutation.mutate()}
            className="inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground disabled:opacity-50"
          >
            {syncMutation.isPending ? (
              <LoadingIcon className="h-3.5 w-3.5" />
            ) : (
              <CloudDownload className="h-3.5 w-3.5" strokeWidth={1.5} />
            )}
            Sync packs
          </button>

          <Button
            type="button"
            size="sm"
            data-testid="new-baseline-definition-btn"
            onClick={openCreateForm}
            className="h-8 px-2.5 text-[12px]"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} />
            New baseline
          </Button>

          <button
            type="button"
            onClick={() => void definitionsQuery.refetch()}
            disabled={definitionsQuery.isFetching}
            aria-label="Refresh baseline definitions"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground disabled:opacity-50"
          >
            <RefreshCw
              className={cn('h-3.5 w-3.5', definitionsQuery.isFetching && 'animate-spin')}
              strokeWidth={1.5}
            />
          </button>
        </div>
      </div>

      {/* Concise dismissible sync result / error strip */}
      {syncResult && (
        <div
          role="status"
          data-testid="sync-packs-result"
          className="flex flex-col gap-1.5 rounded-md border border-border bg-card/70 px-3 py-2 text-[12px] text-foreground"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
              <span className="font-mono text-[11.5px] font-medium">{syncResult.channelId}</span>
              <span className="text-muted-foreground">{syncResult.outcome}</span>
              <span className="font-mono text-[11.5px] tabular-nums">+{syncResult.added} added</span>
              <span className="font-mono text-[11.5px] tabular-nums">
                {syncResult.updated} updated
              </span>
              <span className="font-mono text-[11.5px] tabular-nums text-muted-foreground">
                {syncResult.unchanged} unchanged
              </span>
              <span className="text-muted-foreground">
                pushed to {syncResult.pushedEndpoints} endpoint
                {syncResult.pushedEndpoints === 1 ? '' : 's'}
              </span>
              {syncResult.pushErrors.length > 0 && (
                <button
                  type="button"
                  title={syncResult.pushErrors.join('\n')}
                  aria-expanded={showPushWarnings}
                  onClick={() => setShowPushWarnings((v) => !v)}
                  className="text-amber-600 underline underline-offset-2 dark:text-amber-400"
                >
                  {syncResult.pushErrors.length} push warning
                  {syncResult.pushErrors.length === 1 ? '' : 's'}
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => setSyncResult(null)}
              aria-label="Dismiss sync result"
              className="text-muted-foreground hover:text-foreground"
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </div>
          {showPushWarnings && syncResult.pushErrors.length > 0 && (
            <ul className="space-y-0.5 border-t border-border/60 pt-1.5 font-mono text-[11px] text-amber-700 dark:text-amber-300">
              {syncResult.pushErrors.map((err, idx) => (
                <li key={idx}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {syncError && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-[12px] text-destructive"
        >
          <span>Pack sync failed: {syncError}</span>
          <button
            type="button"
            onClick={() => setSyncError(null)}
            aria-label="Dismiss sync error"
            className="hover:opacity-80"
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      )}

      {/* Main split: open 5-column table + inline right-hand inspector card */}
      <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
        <div className="min-w-0 flex-1">
          {definitionsQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-16 text-[12px] text-muted-foreground">
              <LoadingIcon className="h-4 w-4" />
              Loading baseline definitions...
            </div>
          ) : definitionsQuery.isError ? (
            <div
              role="alert"
              className="flex flex-col items-center justify-center gap-2 px-4 py-12 text-center"
            >
              <div className="text-[13px] font-medium text-destructive">
                Could not load baseline definitions
              </div>
              <div className="font-mono text-[11.5px] text-muted-foreground">
                {definitionsQuery.error instanceof Error
                  ? definitionsQuery.error.message
                  : String(definitionsQuery.error)}
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void definitionsQuery.refetch()}
                className="mt-1 h-7 text-[11.5px]"
              >
                Retry
              </Button>
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="px-4 py-16 text-center">
              <div className="text-[13px] font-medium text-foreground">
                {hasActiveFilters
                  ? 'No baseline definitions match these filters'
                  : 'No baseline definitions found'}
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                {hasActiveFilters
                  ? 'Try adjusting the source, family, state, or search filter.'
                  : 'Sync packs or create a custom OCSF baseline to get started.'}
              </div>
              {hasActiveFilters && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setOriginFilter('all');
                    setFamilyFilter('all');
                    setStateFilter('all');
                    setSearchInput('');
                  }}
                  className="mt-3 h-7 text-[11.5px]"
                >
                  Clear filters
                </Button>
              )}
            </div>
          ) : (
            <>
              <div
                className="overflow-x-auto"
                tabIndex={0}
                role="region"
                aria-label="Baseline definitions"
              >
                <table
                  className="w-full border-collapse text-left"
                  data-testid="baseline-definitions-table"
                >
                  <thead>
                    <tr className="border-b border-border/70 text-[11.5px] font-normal text-muted-foreground">
                      <th className="py-2.5 pl-2 pr-3 font-normal">Baseline</th>
                      <th className="px-3 py-2.5 font-normal">Source</th>
                      <th className="px-3 py-2.5 font-normal">Family</th>
                      <th className="px-3 py-2.5 font-normal">Mode</th>
                      <th className="py-2.5 pl-3 pr-2 text-right font-normal">Enabled</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50 border-b border-border/50">
                    {filteredItems.map((item) => {
                      const rowPending = Boolean(pendingSlugs[item.slug]);
                      const isSelected = selectedSlug === item.slug;
                      const relHealth =
                        relationHealthMap.get(item.slug) ??
                        relationHealthMap.get(`custom.${item.slug}`);
                      const isNoisyLive = Boolean(relHealth?.noisy && !item.shadow);

                      return (
                        <tr
                          key={item.slug}
                          tabIndex={0}
                          data-testid="baseline-definition-row"
                          data-slug={item.slug}
                          data-selected={isSelected ? 'true' : 'false'}
                          onClick={() => handleRowSelect(item)}
                          onKeyDown={(e) => {
                            if (e.target !== e.currentTarget) return;
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              handleRowSelect(item);
                            }
                          }}
                          className={cn(
                            'cursor-pointer transition-colors focus-visible:bg-primary/[0.08] focus-visible:outline-none',
                            isSelected
                              ? 'bg-primary/[0.09] hover:bg-primary/[0.11]'
                              : 'hover:bg-foreground/[0.03]',
                          )}
                        >
                          <td className="max-w-[340px] py-3 pl-2 pr-3">
                            <span
                              className={cn(
                                'block truncate text-[13px]',
                                item.enabled
                                  ? 'font-medium text-foreground'
                                  : 'font-normal text-muted-foreground',
                              )}
                              title={item.slug}
                            >
                              {item.name}
                            </span>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 text-[12.5px] text-muted-foreground">
                            {sourceDisplayLabel(item.origin)}
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 text-[12.5px] text-muted-foreground">
                            {familyLabel(item.family)}
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 text-[12.5px]">
                            <span
                              className={cn(
                                'inline-flex items-center gap-1.5',
                                isNoisyLive
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : !item.shadow && item.enabled
                                    ? 'text-foreground/80'
                                    : 'text-muted-foreground',
                              )}
                              title={
                                isNoisyLive && relHealth?.precision != null
                                  ? `Low 30d precision (${Math.round(relHealth.precision * 100)}%)`
                                  : undefined
                              }
                            >
                              {isNoisyLive && (
                                <span
                                  className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500"
                                  aria-hidden="true"
                                />
                              )}
                              {item.shadow ? 'Shadow' : 'Live'}
                            </span>
                          </td>

                          <td
                            className="whitespace-nowrap py-3 pl-3 pr-2 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex justify-end">
                              <EnabledSwitch
                                item={item}
                                disabled={rowPending}
                                onToggle={(enabled) => handlePatch(item.slug, { enabled })}
                              />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Quiet footer */}
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 px-2 text-[11.5px] text-muted-foreground">
                <span className="tabular-nums" data-testid="definitions-count-footer">
                  {filteredItems.length} of {data?.total ?? items.length} baseline
                  {(data?.total ?? items.length) === 1 ? '' : 's'}
                </span>
                <span data-testid="definitions-channel-status">
                  {channelStatus?.lastError ? (
                    <span
                      className="text-amber-600 dark:text-amber-400"
                      title={channelStatus.lastError}
                    >
                      Sync error on {channelName}
                    </span>
                  ) : channelStatus?.installedSequence != null ? (
                    <span
                      title={
                        channelStatus.lastAppliedAt
                          ? `Last applied ${formatUTCCompact(channelStatus.lastAppliedAt)}`
                          : undefined
                      }
                    >
                      Synced from {channelName} (#{channelStatus.installedSequence})
                    </span>
                  ) : (
                    <>Synced from {channelName}</>
                  )}
                </span>
              </div>
            </>
          )}
        </div>

        {/* Inline right-hand summary inspector card */}
        {selectedItem && (
          <DefinitionSummaryCard
            item={selectedItem}
            relHealth={selectedRelHealth}
            pending={Boolean(pendingSlugs[selectedItem.slug])}
            onClose={() => setSelectedSlug(null)}
            onPatch={handlePatch}
            onEdit={openEditForm}
            onDelete={setDeleteTarget}
            onCloneAsCustom={openCloneForm}
            onOpenFullSpec={(item) => setDetailSheetSlug(item.slug)}
          />
        )}
      </div>

      {/* Read-only inspect DetailSheet for built-in & pack definitions */}
      <DefinitionInspectSheet
        item={detailSheetItem}
        open={detailSheetItem !== null}
        onOpenChange={(next) => {
          if (!next) setDetailSheetSlug(null);
        }}
        pending={detailSheetItem ? Boolean(pendingSlugs[detailSheetItem.slug]) : false}
        onPatch={handlePatch}
        onCloneAsCustom={openCloneForm}
      />

      {/* Right-side FormSheet for creating / editing custom definitions */}
      <BaselineDefinitionFormSheet
        open={formOpen}
        onOpenChange={(next) => {
          setFormOpen(next);
          if (!next) {
            setEditingItem(null);
            setCloneSource(null);
          }
        }}
        editing={editingItem}
        cloneFrom={cloneSource}
      />

      {/* Confirm dialog for deleting custom baseline definitions */}
      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(next) => {
          if (!next) setDeleteTarget(null);
        }}
        title="Delete custom baseline?"
        description={
          deleteTarget ? (
            <>
              Permanently remove{' '}
              <span className="font-medium text-foreground">{deleteTarget.name}</span> (
              <span className="font-mono text-foreground">custom.{deleteTarget.slug}</span>).
              Existing historical deviations stay queryable, but no new baselines will be learned.
            </>
          ) : undefined
        }
        confirmLabel="Delete baseline"
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.slug);
        }}
      />
    </div>
  );
}

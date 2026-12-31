// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Source Visibility — per-source RBAC scoping (NAN-1802, backend NAN-1789).
 *
 * Master/detail admin surface for the restricted-source registry:
 *   • LEFT   — the restricted-source registry. Each listed `source_type` is
 *              invisible-by-default; add via a picker of ingested source types
 *              (stores the raw string), remove with a ConfirmDialog.
 *   • RIGHT  — for the selected restricted source, its group grants. List
 *              granted groups, add a grant via a group picker, revoke with a
 *              ConfirmDialog. Granting the "Everyone" system group re-opens the
 *              source for all users — surfaced as a distinct "Visible to
 *              everyone" state, not a trick.
 *
 * Model: an EMPTY registry = allow-all (every source visible to everyone).
 * The enforceable unit is the event-borne `source_type` STRING.
 *
 * Read requires `source_scopes:view`; every mutation is gated on
 * `source_scopes:manage` (manage controls are hidden/disabled without it).
 */

import { useEffect, useMemo, useState } from 'react';
import {
  Eye,
  EyeOff,
  Plus,
  Search as SearchIcon,
  ShieldCheck,
  Users as UsersIcon,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { StatusText } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import {
  api,
  EVERYONE_GROUP_ID,
  EVERYONE_GROUP_TYPEID,
  type RestrictedSource,
  type SourceScopeGrant,
  type GroupDetail,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { SuggestionInput } from '@/components/ui/suggestion-input';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { PageHeader } from '@/components/ui/page-header';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { InfoTip } from '@/components/ui/info-tip';
import { TooltipProvider } from '@/components/ui/tooltip';
import { formatUTC } from '@/lib/date-utils';
import { Term } from '@/components/ui/term';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';

function isEveryone(groupId: string): boolean {
  return groupId === EVERYONE_GROUP_TYPEID || groupId === EVERYONE_GROUP_ID;
}

// ---------------------------------------------------------------------------
// Registry list item (master)
// ---------------------------------------------------------------------------

function RegistryItem({
  source,
  selected,
  everyoneGranted,
  onSelect,
}: {
  source: RestrictedSource;
  selected: boolean;
  everyoneGranted: boolean | undefined;
  onSelect: (st: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onSelect(source.source_type)}
      className={cn(
        'w-full text-left px-3 py-2.5 border-b border-border/60 flex items-start gap-2.5 transition-colors',
        selected ? 'bg-foreground/[0.04]' : 'hover:bg-card/50',
      )}
    >
      <div className="min-w-0 flex-1">
        <div className="font-mono text-[12px] text-foreground truncate leading-tight">
          {source.source_type}
        </div>
        {source.description && (
          <div className="text-[11px] text-muted-foreground truncate mt-0.5">{source.description}</div>
        )}
        <div className="flex items-center gap-1.5 mt-1">
          {everyoneGranted ? (
            <StatusText tone="success" className="font-normal">
              Visible to everyone
            </StatusText>
          ) : (
            <StatusText tone="warning" className="font-normal">
              Restricted
            </StatusText>
          )}
        </div>
      </div>
    </button>
  );
}

// ---------------------------------------------------------------------------
// Grants detail (right)
// ---------------------------------------------------------------------------

function GrantsDetail({
  source,
  grants,
  loading,
  canManage,
  onAddGrant,
  onRevoke,
  onRemoveRestricted,
}: {
  source: RestrictedSource;
  grants: SourceScopeGrant[];
  loading: boolean;
  canManage: boolean;
  onAddGrant: () => void;
  onRevoke: (grant: SourceScopeGrant) => void;
  onRemoveRestricted: () => void;
}) {
  const everyoneGrant = grants.find((g) => isEveryone(g.group_id));

  return (
    <div className="flex-1 overflow-y-auto scrollbar-thin">
      {/* Header */}
      <div className="px-6 pt-5 pb-4 border-b border-border">
        <div className="flex items-center gap-3">
          <div className="min-w-0 flex-1">
            <div className="font-mono text-[12.5px] font-semibold text-foreground truncate">
              {source.source_type}
            </div>
            {source.description && (
              <div className="text-[12px] text-muted-foreground mt-1">
                {source.description}
              </div>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {canManage && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-8 text-[12px] px-2.5"
                onClick={onAddGrant}
              >
                <Plus className="w-[11px] h-[11px]" />
                Grant group
              </Button>
            )}
          </div>
        </div>
      </div>

      {/* Body */}
      <div className="px-6 pt-5 pb-6 flex flex-col gap-6">
        {/* Effective-state banner */}
        {everyoneGrant ? (
          <Notice icon={<Eye className="h-3.5 w-3.5" strokeWidth={1.5} />}>
              Granted to <span className="text-foreground font-medium">Everyone</span>, so it is{' '}
              <span className="text-foreground font-medium">effectively un-restricted</span>. Revoke the
              Everyone grant to restrict it to the groups below.
          </Notice>
        ) : (
          <Notice tone="warning" icon={<EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />}>
              Hidden by default. Only members of the{' '}
              <span className="text-foreground font-medium">{grants.length}</span> granted group
              {grants.length === 1 ? '' : 's'} below can see events from this source.
          </Notice>
        )}

        {/* Meta grid */}
        <div className="flex flex-wrap gap-x-10 gap-y-4">
          <div>
            <div className="text-[11.5px] text-muted-foreground mb-1">
              Granted groups
            </div>
            <div className="font-mono text-[12px] text-foreground tabular-nums">{grants.length}</div>
          </div>
          <div>
            <div className="text-[11.5px] text-muted-foreground mb-1">
              Restricted since
            </div>
            <div className="font-mono text-[12px] text-foreground">{formatUTC(source.created_at)}</div>
          </div>
          <div>
            <div className="text-[11.5px] text-muted-foreground mb-1">
              Added by
            </div>
            <div className="font-mono text-[12px] text-foreground truncate">
              {source.created_by || '-'}
            </div>
          </div>
        </div>

        {/* Grants table */}
        <div>
          <div className="flex items-center gap-2 mb-2">
            <h2 className="text-[12.5px] font-semibold text-foreground">Group grants</h2>
          </div>
          <div className="overflow-x-auto">
            <div className="min-w-[560px]">
            <div className="grid grid-cols-[20px_minmax(160px,2fr)_minmax(120px,1fr)_120px_28px] gap-3 px-3 py-1.5 border-b border-border text-[11.5px] text-muted-foreground font-medium">
              <span />
              <span>Group</span>
              <span>Granted by</span>
              <span>Granted</span>
              <span />
            </div>
            {loading ? (
              <div className="px-4 py-6 text-center">
                <LoadingIcon className="w-4 h-4 text-muted-foreground inline" />
              </div>
            ) : grants.length === 0 ? (
              <div className="px-4 py-6 text-center text-[11.5px] text-muted-foreground">
                No groups granted yet, so nobody can see this source.
              </div>
            ) : (
              grants.map((g) => {
                const everyone = isEveryone(g.group_id);
                return (
                  <div
                    key={g.group_id}
                    className="grid grid-cols-[20px_minmax(160px,2fr)_minmax(120px,1fr)_120px_28px] gap-3 items-center px-3 h-9 border-b border-border/60 last:border-b-0 hover:bg-card/50 transition-colors"
                  >
                    {everyone ? (
                      <Eye className="w-[13px] h-[13px] text-muted-foreground" strokeWidth={1.5} />
                    ) : (
                      <UsersIcon className="w-[13px] h-[13px] text-muted-foreground" />
                    )}
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[12px] text-foreground truncate">{g.group_name}</span>
                      {everyone && (
                        <span className="text-[11px] text-muted-foreground shrink-0">
                          Un-restricted
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground truncate">
                      {g.created_by || '-'}
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground truncate">
                      {formatUTC(g.created_at)}
                    </div>
                    {canManage ? (
                      <button
                        type="button"
                        onClick={() => onRevoke(g)}
                        className="w-6 h-6 rounded flex items-center justify-center text-muted-foreground hover:text-destructive hover:bg-destructive/10 transition-colors"
                        title={everyone ? 'Revoke and restrict this source again' : 'Revoke grant'}
                      >
                        <Trash2 className="w-[12px] h-[12px]" />
                      </button>
                    ) : (
                      <span />
                    )}
                  </div>
                );
              })
            )}
            </div>
          </div>
        </div>

        {/* Danger zone — remove restriction */}
        {canManage && (
          <div className="border-t border-border pt-4 flex flex-wrap items-center gap-x-6 gap-y-2">
            <div className="text-[12px] text-muted-foreground">
              Removing the restriction deletes all grants and makes{' '}
              <span className="font-mono text-foreground">{source.source_type}</span> visible to
              everyone again.
            </div>
            <button
              type="button"
              onClick={onRemoveRestricted}
              className="text-[12px] text-destructive hover:underline shrink-0"
            >
              Remove restriction
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Add-restricted dialog
// ---------------------------------------------------------------------------

function AddRestrictedDialog({
  open,
  onOpenChange,
  ingestedTypes,
  alreadyRestricted,
  onCreate,
  saving,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  ingestedTypes: string[];
  alreadyRestricted: Set<string>;
  onCreate: (sourceType: string, description: string) => void;
  saving: boolean;
}) {
  const [sourceType, setSourceType] = useState('');
  const [description, setDescription] = useState('');

  useEffect(() => {
    if (open) {
      setSourceType('');
      setDescription('');
    }
  }, [open]);

  // Suggest ingested types that aren't already restricted, but allow any string.
  const suggestions = useMemo(
    () => ingestedTypes.filter((t) => !alreadyRestricted.has(t)),
    [ingestedTypes, alreadyRestricted],
  );

  const trimmed = sourceType.trim();
  const dup = alreadyRestricted.has(trimmed);
  const canSubmit = trimmed.length > 0 && !dup && !saving;

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title="Restrict a source"
      description={
        <>
          Hides a <span className="font-mono text-foreground/80">metadata.log_source</span> from everyone until you
          grant groups.
        </>
      }
      onSubmit={() => onCreate(trimmed, description.trim())}
      submitOnEnter={false}
      submitLabel="Restrict source"
      submitDisabled={!canSubmit}
      pending={saving}
    >
        <div className="flex flex-col gap-4">
          <div>
            <label className="text-[12px] text-foreground font-medium mb-1.5 block">
              Log source (<span className="font-mono">metadata.log_source</span>)
            </label>
            <SuggestionInput
              value={sourceType}
              onValueChange={setSourceType}
              options={suggestions}
              placeholder="e.g. aws_cloudtrail"
              className="h-8 font-mono text-[12px]"
              optionClassName="font-mono text-[12px]"
              autoFocus
            />
            {dup ? (
              <div className="text-[11px] text-warning mt-1">
                This source is already restricted.
              </div>
            ) : (
              <div className="text-[11px] text-muted-foreground/70 mt-1">
                Pick an ingested log source or type any <span className="font-mono">metadata.log_source</span> value.
              </div>
            )}
          </div>

          <div>
            <label className="text-[12px] text-foreground font-medium mb-1.5 block">
              Description <span className="text-muted-foreground/60">(optional)</span>
            </label>
            <Input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Why is this source restricted?"
              className="h-8 text-[12px]"
            />
          </div>
        </div>

    </FormSheet>
  );
}

// ---------------------------------------------------------------------------
// Add-grant dialog
// ---------------------------------------------------------------------------

function AddGrantDialog({
  open,
  onOpenChange,
  sourceType,
  groups,
  grantedGroupIds,
  onGrant,
  saving,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sourceType: string;
  groups: GroupDetail[];
  grantedGroupIds: Set<string>;
  onGrant: (groupId: string) => void;
  saving: boolean;
}) {
  const [groupId, setGroupId] = useState('');

  useEffect(() => {
    if (open) setGroupId('');
  }, [open]);

  const available = useMemo(
    () => groups.filter((g) => !grantedGroupIds.has(g.id)),
    [groups, grantedGroupIds],
  );

  const selectedIsEveryone = isEveryone(groupId);
  const canSubmit = groupId.length > 0 && !saving;

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title="Grant group access"
      description={
        <>
          Give a group visibility of <span className="font-mono text-foreground/80">{sourceType}</span>.
        </>
      }
      onSubmit={() => onGrant(groupId)}
      submitOnEnter={false}
      submitLabel="Grant access"
      submitDisabled={!canSubmit}
      pending={saving}
    >
        <div className="flex flex-col gap-4">
          <div>
            <label className="text-[12px] text-foreground font-medium mb-1.5 block">
              Group
            </label>
            <Select value={groupId} onValueChange={setGroupId}>
              <SelectTrigger className="h-8 text-[12px]">
                <SelectValue placeholder="Select a group…" />
              </SelectTrigger>
              <SelectContent>
                {available.length === 0 ? (
                  <div className="px-2 py-2 text-[11.5px] text-muted-foreground">
                    All groups already granted.
                  </div>
                ) : (
                  available.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      <span className="flex items-center gap-2">
                        {isEveryone(g.id) ? (
                          <Eye className="w-[12px] h-[12px] text-muted-foreground" strokeWidth={1.5} />
                        ) : (
                          <UsersIcon className="w-[12px] h-[12px] text-muted-foreground" />
                        )}
                        {g.name}
                        {g.is_system && (
                          <span className="font-mono text-[11px] text-muted-foreground/70">
                            system
                          </span>
                        )}
                      </span>
                    </SelectItem>
                  ))
                )}
              </SelectContent>
            </Select>
          </div>

          {selectedIsEveryone && (
            <Notice icon={<Eye className="h-3.5 w-3.5" strokeWidth={1.5} />}>
                Granting <span className="font-medium text-foreground">Everyone</span> un-restricts
                this source: every user sees its events again.
            </Notice>
          )}
        </div>

    </FormSheet>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

export function SourceScopes() {
  useDocumentTitle('Source Visibility');
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const canManage = hasPermission('source_scopes:manage');
  const canViewGroups = hasPermission('groups:view');

  const [restricted, setRestricted] = useState<RestrictedSource[]>([]);
  const [groups, setGroups] = useState<GroupDetail[]>([]);
  const [ingestedTypes, setIngestedTypes] = useState<string[]>([]);
  const [sourceTypesWarning, setSourceTypesWarning] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string | null>(null);

  // Grants for the selected source_type.
  const [grants, setGrants] = useState<SourceScopeGrant[]>([]);
  const [grantsLoading, setGrantsLoading] = useState(false);

  // Everyone-granted status per source_type, eager-loaded so the master list
  // immediately renders the accurate "Visible to everyone" vs "Restricted" badge.
  const [everyoneMap, setEveryoneMap] = useState<Record<string, boolean>>({});

  const [showAddRestricted, setShowAddRestricted] = useState(false);
  const [showAddGrant, setShowAddGrant] = useState(false);
  const [pendingRemove, setPendingRemove] = useState<RestrictedSource | null>(null);
  const [pendingRevoke, setPendingRevoke] = useState<SourceScopeGrant | null>(null);
  const [saving, setSaving] = useState(false);

  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'settings',
      title: selected ? `Source Visibility · ${selected}` : 'Source Visibility',
      entity: selected ? { kind: 'source_scope', id: selected, name: selected } : undefined,
      facts: [
        { label: 'restricted', value: `${restricted.length} source types` },
        ...(selected ? [{ label: 'selected', value: `${selected} (${grants.length} group grants)` }] : []),
      ],
      data: {
        restricted_count: restricted.length,
        selected_source_type: selected,
        selected_grants: grants.slice(0, 15).map((g) => ({
          group_id: g.group_id,
          group_name: g.group_name,
          is_everyone: isEveryone(g.group_id),
        })),
        restricted_sources: restricted.slice(0, 15).map((r) => ({
          source_type: r.source_type,
          description: r.description ?? null,
          visible_to_everyone: everyoneMap[r.source_type] ?? null,
        })),
      },
    }),
    suggestions: [
      'Which restricted sources currently have zero group grants?',
      'Explain how per-source RBAC visibility interacts with alerts and hunts',
    ],
  });

  const fetchRestricted = async (keepSelection = true) => {
    setLoading(true);
    try {
      const [res, groupsRes, typesRes] = await Promise.all([
        api.sourceScopes.listRestricted(),
        canViewGroups
          ? api.listGroups().catch(() => ({ groups: [] as GroupDetail[], total: 0 }))
          : Promise.resolve({ groups: [] as GroupDetail[], total: 0 }),
        canManage
          ? api.getSourceTypes().then(
              (items) => ({ ok: true as const, items }),
              (err) => ({ ok: false as const, error: err instanceof Error ? err.message : 'Failed to load ingested log sources' }),
            )
          : Promise.resolve({ ok: true as const, items: [] as [string, number][] }),
      ]);
      setRestricted(res.restricted);
      setGroups(groupsRes.groups);
      if (typesRes.ok) {
        setIngestedTypes(typesRes.items.map(([st]) => st));
        setSourceTypesWarning(null);
      } else {
        setIngestedTypes([]);
        setSourceTypesWarning(typesRes.error);
      }
      if (!keepSelection || selected == null) {
        setSelected(res.restricted[0]?.source_type ?? null);
      } else if (!res.restricted.some((r) => r.source_type === selected)) {
        setSelected(res.restricted[0]?.source_type ?? null);
      }

      // Eager-load grant status for restricted sources so the left rail's
      // Everyone badge is accurate before the user clicks each item.
      if (res.restricted.length > 0) {
        const subset = res.restricted.slice(0, 50);
        const settled = await Promise.allSettled(
          subset.map(async (item) => {
            const list = await api.sourceScopes.listGrants(item.source_type);
            return [item.source_type, list.some((g) => isEveryone(g.group_id))] as const;
          }),
        );
        const map: Record<string, boolean> = {};
        for (const entry of settled) {
          if (entry.status === 'fulfilled') {
            map[entry.value[0]] = entry.value[1];
          }
        }
        setEveryoneMap((prev) => ({ ...prev, ...map }));
      }
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to load source scopes',
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchRestricted(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Load grants whenever the selection changes.
  useEffect(() => {
    if (selected == null) {
      setGrants([]);
      return;
    }
    let cancelled = false;
    setGrantsLoading(true);
    api.sourceScopes
      .listGrants(selected)
      .then((res) => {
        if (cancelled) return;
        setGrants(res);
        setEveryoneMap((prev) => ({
          ...prev,
          [selected]: res.some((g) => isEveryone(g.group_id)),
        }));
      })
      .catch((err) => {
        if (cancelled) return;
        setGrants([]);
        toast({
          title: 'Error',
          description: err instanceof Error ? err.message : 'Failed to load grants',
          variant: 'destructive',
        });
      })
      .finally(() => {
        if (!cancelled) setGrantsLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return restricted;
    return restricted.filter(
      (r) =>
        r.source_type.toLowerCase().includes(q) ||
        (r.description?.toLowerCase().includes(q) ?? false),
    );
  }, [query, restricted]);

  const selectedSource = restricted.find((r) => r.source_type === selected) ?? null;
  const grantedGroupIds = useMemo(() => new Set(grants.map((g) => g.group_id)), [grants]);
  const restrictedSet = useMemo(
    () => new Set(restricted.map((r) => r.source_type)),
    [restricted],
  );

  const reloadGrants = async (sourceType: string) => {
    setGrantsLoading(true);
    try {
      const res = await api.sourceScopes.listGrants(sourceType);
      setGrants(res);
      setEveryoneMap((prev) => ({
        ...prev,
        [sourceType]: res.some((g) => isEveryone(g.group_id)),
      }));
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to reload grants',
        variant: 'destructive',
      });
    } finally {
      setGrantsLoading(false);
    }
  };

  const handleCreateRestricted = async (sourceType: string, description: string) => {
    setSaving(true);
    try {
      await api.sourceScopes.addRestricted({
        source_type: sourceType,
        ...(description ? { description } : {}),
      });
      toast({ title: 'Source restricted', description: `${sourceType} is now invisible by default.` });
      setShowAddRestricted(false);
      await fetchRestricted(false);
      setSelected(sourceType);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to restrict source',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRemoveRestricted = async () => {
    if (!pendingRemove) return;
    setSaving(true);
    try {
      await api.sourceScopes.removeRestricted(pendingRemove.source_type);
      toast({
        title: 'Restriction removed',
        description: `${pendingRemove.source_type} is visible to everyone again.`,
      });
      setPendingRemove(null);
      await fetchRestricted(false);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to remove restriction',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleAddGrant = async (groupId: string) => {
    if (!selected) return;
    setSaving(true);
    try {
      await api.sourceScopes.addGrant({ source_type: selected, group_id: groupId });
      toast({ title: 'Grant added' });
      setShowAddGrant(false);
      await reloadGrants(selected);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to add grant',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRevoke = async () => {
    if (!pendingRevoke || !selected) return;
    setSaving(true);
    try {
      await api.sourceScopes.removeGrant(pendingRevoke.source_type, pendingRevoke.group_id);
      toast({ title: 'Grant revoked' });
      setPendingRevoke(null);
      await reloadGrants(selected);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to revoke grant',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const modelHelp = (
    <>
      By default everyone sees every source. Once you restrict a source, only the groups you grant
      can see its events. Grant the <span className="font-medium">Everyone</span> group to open it
      to all users again.
    </>
  );

  return (
    <TooltipProvider delayDuration={200}>
      <div className="h-full flex flex-col min-h-0">
        {/* Title + subtitle (breadcrumb comes from the global Settings TopBar) */}
        <div className="shrink-0 px-6 pt-5 pb-4 border-b border-border">
          <PageHeader
            title={<Term id="source-visibility">Source Visibility</Term>}
            badge={<InfoTip label="About source visibility" side="bottom">{modelHelp}</InfoTip>}
            description={
              <>
                Choose which groups can see events from each log source (<span className="font-mono text-[11px] text-foreground/80">metadata.log_source</span>).
              </>
            }
          />
          {sourceTypesWarning && (
            <p role="status" className="text-[11px] text-warning mt-1">
              Log source suggestions unavailable: {sourceTypesWarning}
            </p>
          )}
        </div>

        <div className="flex-1 flex min-h-0">
          {/* Master — restricted registry */}
          <div
            className="w-[320px] shrink-0 flex flex-col border-r border-border"
            style={{ background: 'var(--panel)' }}
          >
            <div className="shrink-0 px-3 py-3 flex items-center gap-2 border-b border-border">
              <div className="h-8 flex-1 rounded-md border border-border bg-card flex items-center gap-2 px-2">
                <SearchIcon className="w-[12px] h-[12px] text-muted-foreground" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter restricted sources…"
                  className="flex-1 bg-transparent outline-none text-[12px] text-foreground placeholder:text-muted-foreground/70"
                />
              </div>
              {canManage && (
                <button
                  type="button"
                  onClick={() => setShowAddRestricted(true)}
                  className="h-8 w-8 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 flex items-center justify-center"
                  title="Restrict a source"
                >
                  <Plus className="w-[12px] h-[12px]" />
                </button>
              )}
            </div>
            <div className="flex-1 overflow-y-auto scrollbar-thin">
              {loading ? (
                <div className="flex items-center justify-center py-12">
                  <LoadingIcon className="w-4 h-4 text-muted-foreground" />
                </div>
              ) : filtered.length === 0 ? (
                <div className="px-4 py-10 text-center">
                  <ShieldCheck className="w-8 h-8 text-muted-foreground/40 mx-auto mb-2" />
                  <div className="text-[12px] font-medium text-foreground">
                    {restricted.length === 0 ? 'Nothing restricted' : 'No matches'}
                  </div>
                  <div className="text-[11px] text-muted-foreground mt-1 leading-relaxed">
                    {restricted.length === 0
                      ? 'Every source is visible to everyone. Restrict a source to scope it to specific groups.'
                      : 'No restricted sources match your filter.'}
                  </div>
                </div>
              ) : (
                filtered.map((r) => (
                  <RegistryItem
                    key={r.source_type}
                    source={r}
                    selected={selected === r.source_type}
                    everyoneGranted={everyoneMap[r.source_type]}
                    onSelect={setSelected}
                  />
                ))
              )}
            </div>
            <div className="shrink-0 h-8 px-3 border-t border-border flex items-center text-[11px] tabular-nums text-muted-foreground">
              {restricted.length} restricted
            </div>
          </div>

          {/* Detail — grants */}
          {selectedSource ? (
            <GrantsDetail
              source={selectedSource}
              grants={grants}
              loading={grantsLoading}
              canManage={canManage}
              onAddGrant={() => setShowAddGrant(true)}
              onRevoke={setPendingRevoke}
              onRemoveRestricted={() => setPendingRemove(selectedSource)}
            />
          ) : (
            <div className="flex-1 flex items-center justify-center text-[12px] text-muted-foreground">
              {loading ? null : restricted.length === 0 ? (
                <div className="text-center px-6">
                  <Eye className="w-7 h-7 text-muted-foreground/45 mx-auto mb-2.5" strokeWidth={1.5} />
                  <div className="text-[12.5px] font-medium text-foreground">Allow-all</div>
                  <div className="text-[11.5px] text-muted-foreground mt-1 leading-relaxed">
                    No sources are restricted. Every user sees every source.
                  </div>
                  {canManage && (
                    <Button
                      type="button"
                      size="sm"
                      className="h-8 text-[11.5px] gap-1.5 mt-4"
                      onClick={() => setShowAddRestricted(true)}
                    >
                      <Plus className="w-[12px] h-[12px]" />
                      Restrict a source
                    </Button>
                  )}
                </div>
              ) : (
                'Select a restricted source.'
              )}
            </div>
          )}
        </div>
      </div>

      <AddRestrictedDialog
        open={showAddRestricted}
        onOpenChange={setShowAddRestricted}
        ingestedTypes={ingestedTypes}
        alreadyRestricted={restrictedSet}
        onCreate={handleCreateRestricted}
        saving={saving}
      />

      {selectedSource && (
        <AddGrantDialog
          open={showAddGrant}
          onOpenChange={setShowAddGrant}
          sourceType={selectedSource.source_type}
          groups={groups}
          grantedGroupIds={grantedGroupIds}
          onGrant={handleAddGrant}
          saving={saving}
        />
      )}

      <ConfirmDialog
        open={!!pendingRemove}
        onOpenChange={(open) => !open && setPendingRemove(null)}
        variant="danger"
        title="Remove restriction"
        description={
          <>
            Make <span className="font-mono text-foreground font-medium">{pendingRemove?.source_type}</span>{' '}
            visible to everyone again? All {' '}
            <span className="text-foreground font-medium">group grants for this source are deleted</span>.
            This cannot be undone.
          </>
        }
        confirmLabel="Remove restriction"
        loadingLabel="Removing…"
        loading={saving}
        onConfirm={handleRemoveRestricted}
      />

      <ConfirmDialog
        open={!!pendingRevoke}
        onOpenChange={(open) => !open && setPendingRevoke(null)}
        variant={pendingRevoke && isEveryone(pendingRevoke.group_id) ? 'warning' : 'danger'}
        title="Revoke grant"
        description={
          pendingRevoke && isEveryone(pendingRevoke.group_id) ? (
            <>
              Revoke the <span className="text-foreground font-medium">Everyone</span> grant? This
              re-restricts{' '}
              <span className="font-mono text-foreground font-medium">{pendingRevoke?.source_type}</span>{' '}
              to only the other granted groups.
            </>
          ) : (
            <>
              Revoke <span className="text-foreground font-medium">{pendingRevoke?.group_name}</span>'s
              access to{' '}
              <span className="font-mono text-foreground font-medium">{pendingRevoke?.source_type}</span>?
            </>
          )
        }
        confirmLabel="Revoke"
        loadingLabel="Revoking…"
        loading={saving}
        onConfirm={handleRevoke}
      />
    </TooltipProvider>
  );
}

export default SourceScopes;

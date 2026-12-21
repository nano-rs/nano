// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Pencil,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Wrench,
  XCircle,
} from 'lucide-react';
import { api } from '@/lib/api';
import {
  formatEtchProposalTrigger,
  type EtchApproveProposalResponse,
  type EtchChangeProposal,
  type EtchFieldDiff,
  type EtchImpactItem,
  type EtchMigrateProposalResponse,
  type EtchMigrateSurface,
  type EtchProposalDetailResponse,
  type EtchProposalStatus,
  type EtchRejectProposalResponse,
  type EtchRollbackProposalResponse,
  type EtchUpdateImpactItemQueryResponse,
  type EtchValidationReport,
} from '@/lib/api/parsers-forge';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Term } from '@/components/ui/term';
import { Textarea } from '@/components/ui/textarea';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';

const SURFACE_LABELS: Record<EtchMigrateSurface, string> = {
  detection_rule: 'Detection Rule',
  hunt: 'Hunt',
  dashboard: 'Dashboard',
  saved_search: 'Saved Search',
  report: 'Report',
};

const SURFACE_PLURAL_LABELS: Record<EtchMigrateSurface, string> = {
  detection_rule: 'Detection Rules',
  hunt: 'Hunts',
  dashboard: 'Dashboards',
  saved_search: 'Saved Searches',
  report: 'Reports',
};

const SURFACE_ORDER: EtchMigrateSurface[] = [
  'detection_rule',
  'hunt',
  'dashboard',
  'saved_search',
  'report',
];

const SEVERITY_RANK: Record<EtchImpactItem['impact_severity'], number> = {
  breaking: 0,
  beneficial: 1,
  informational: 2,
};

function getProposalStatusMeta(status: EtchProposalStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case 'pending_review':
      return {
        label: 'Pending review',
        className:
          'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
      };
    case 'auto_migrating':
      return {
        label: 'Auto-migrating',
        className:
          'border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-400',
      };
    case 'promoted_pivt_auto':
      return {
        label: 'Auto-migrated (pivt)',
        className:
          'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
      };
    case 'promoted_after_review':
      return {
        label: 'Promoted',
        className:
          'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
      };
    case 'promoted_auto':
      return {
        label: 'Auto-promoted',
        className:
          'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
      };
    case 'rejected':
      return {
        label: 'Rejected',
        className:
          'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400',
      };
    case 'rolled_back':
      return {
        label: 'Rolled back',
        className:
          'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
      };
    case 'superseded':
      return {
        label: 'Superseded',
        className: 'border-border bg-muted/60 text-muted-foreground',
      };
  }
}

function isRollbackableStatus(status: EtchProposalStatus): boolean {
  return (
    status === 'promoted_pivt_auto' ||
    status === 'promoted_after_review' ||
    status === 'promoted_auto'
  );
}

export function ProposalStatusBadge({ status }: { status: EtchProposalStatus }) {
  const meta = getProposalStatusMeta(status);
  return (
    <span
      className={cn(
        'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-medium whitespace-nowrap',
        meta.className,
      )}
    >
      {meta.label}
    </span>
  );
}

function formatRewriteSource(source: EtchImpactItem['rewrite_source']): string | null {
  switch (source) {
    case 'deterministic_ast':
      return 'AST rewrite';
    case 'pivt_ai':
      return 'pivt rewrite';
    case 'manual':
      return 'Manual edit';
    default:
      return null;
  }
}

function formatApplyStatus(status: EtchImpactItem['apply_status']): {
  label: string;
  className: string;
} | null {
  switch (status) {
    case 'applied':
      return {
        label: 'Applied',
        className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
      };
    case 'rolled_back':
      return {
        label: 'Rolled back',
        className: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400',
      };
    case 'failed':
      return {
        label: 'Apply failed',
        className: 'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400',
      };
    case 'skipped':
      return {
        label: 'Skipped',
        className: 'border-border bg-muted/50 text-muted-foreground',
      };
    default:
      return null;
  }
}

function ValidationCheckPill({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]',
        ok
          ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
          : 'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400',
      )}
    >
      {ok ? (
        <CheckCircle2 className="w-2.5 h-2.5 shrink-0" />
      ) : (
        <XCircle className="w-2.5 h-2.5 shrink-0" />
      )}
      {label}
    </span>
  );
}

function ValidationReportPills({ report }: { report: EtchValidationReport }) {
  const shapeOk = report.sample_check_ok && report.realtime_compat_ok && report.projection_ok;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <ValidationCheckPill label="Parse" ok={report.parse_ok} />
      <ValidationCheckPill label="Fields cleared" ok={report.removed_fields_cleared} />
      <ValidationCheckPill label="Live query" ok={report.live_exec_ok} />
      <ValidationCheckPill label="Shape" ok={shapeOk} />
      {!report.sample_check_ok && <ValidationCheckPill label="Sample" ok={false} />}
      {!report.realtime_compat_ok && <ValidationCheckPill label="Realtime" ok={false} />}
      {!report.projection_ok && <ValidationCheckPill label="Projection" ok={false} />}
    </div>
  );
}

function FieldDiffSection({ diff }: { diff: EtchFieldDiff }) {
  const isEmpty =
    diff.added_fields.length === 0 &&
    diff.removed_fields.length === 0 &&
    diff.moved_fields.length === 0 &&
    diff.type_changes.length === 0 &&
    diff.class_uid_changes.length === 0;

  return (
    <section aria-label="Field diff" className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-[10px] font-medium uppercase tracking-[0.12em] text-muted-foreground">
          Field diff
        </h3>
        <span className="font-mono text-[10.5px] text-muted-foreground">
          {diff.samples_compared} {diff.samples_compared === 1 ? 'sample' : 'samples'} compared
        </span>
      </div>

      {isEmpty ? (
        <div className="rounded border border-border bg-background/50 px-3 py-2 text-[11.5px] text-muted-foreground">
          No field-level diff changes recorded for this proposal.
        </div>
      ) : (
        <div className="rounded border border-border bg-background/50 p-3 space-y-2.5">
          {diff.added_fields.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {diff.added_fields.map((field) => (
                <span
                  key={`add-${field}`}
                  className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-700 dark:text-emerald-400"
                >
                  +{field}
                </span>
              ))}
            </div>
          )}

          {diff.removed_fields.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {diff.removed_fields.map((field) => (
                <span
                  key={`rem-${field}`}
                  className="inline-flex items-center rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[11px] text-red-700 dark:text-red-400"
                >
                  -{field}
                </span>
              ))}
            </div>
          )}

          {diff.moved_fields.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {diff.moved_fields.map((moved) => (
                <span
                  key={`move-${moved.old_path}-${moved.new_path}`}
                  className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-amber-800 dark:text-amber-300"
                >
                  <span>{moved.old_path}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" />
                  <span className="font-semibold">{moved.new_path}</span>
                  <span className="text-[10px] opacity-80">
                    ({Math.round(moved.confidence * 100)}% · {moved.sample_matches})
                  </span>
                </span>
              ))}
            </div>
          )}

          {(diff.type_changes.length > 0 || diff.class_uid_changes.length > 0) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {diff.type_changes.map((tc) => (
                <span
                  key={`type-${tc.path}`}
                  className="inline-flex items-center gap-1 rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] text-sky-800 dark:text-sky-300"
                >
                  <span>{tc.path}:</span>
                  <span>{tc.old_type}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" />
                  <span className="font-semibold">{tc.new_type}</span>
                </span>
              ))}

              {diff.class_uid_changes.map((cc, idx) => (
                <span
                  key={`class-${cc.old_class_uid}-${cc.new_class_uid}-${idx}`}
                  className={cn(
                    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px]',
                    cc.is_base_event_recovery
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                      : 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300',
                  )}
                >
                  <span>class_uid {cc.old_class_uid}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" />
                  <span className="font-semibold">{cc.new_class_uid}</span>
                  {cc.is_base_event_recovery && (
                    <span className="text-[10px] opacity-85">· Base Event recovery</span>
                  )}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export interface EtchProposalSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  proposal: EtchChangeProposal | null;
  items: EtchImpactItem[];
  isLoading: boolean;
  error: Error | null;
  onRetry: () => void;
  canManageProposals: boolean;
  pivtCanRun: boolean;
}

export function EtchProposalSheet({
  open,
  onOpenChange,
  proposal,
  items,
  isLoading,
  error,
  onRetry,
  canManageProposals,
  pivtCanRun,
}: EtchProposalSheetProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [editingItemId, setEditingItemId] = useState<string | null>(null);
  const [draftQuery, setDraftQuery] = useState('');
  const [forcePromoteWithoutMigrations, setForcePromoteWithoutMigrations] = useState(false);
  const [rejectDialogOpen, setRejectDialogOpen] = useState(false);
  const [rejectReason, setRejectReason] = useState('');
  const [rollbackDialogOpen, setRollbackDialogOpen] = useState(false);
  const [rollbackReason, setRollbackReason] = useState('');
  const [migratingItemId, setMigratingItemId] = useState<string | null>(null);

  const proposalId = proposal?.id ?? null;

  useEffect(() => {
    setEditingItemId(null);
    setDraftQuery('');
    setForcePromoteWithoutMigrations(false);
    setRejectDialogOpen(false);
    setRejectReason('');
    setRollbackDialogOpen(false);
    setRollbackReason('');
    setMigratingItemId(null);
  }, [proposalId, open]);

  const invalidateListQueries = () => {
    void queryClient.invalidateQueries({ queryKey: ['parsers-forge', 'proposals'] });
    void queryClient.invalidateQueries({ queryKey: ['settings', 'etch-auto-heal'] });
    void queryClient.invalidateQueries({ queryKey: ['parsers-forge', 'status'] });
  };

  const migrateMutation = useMutation<
    EtchMigrateProposalResponse,
    Error,
    { id: string; itemId?: string }
  >({
    mutationFn: ({ id, itemId }) => {
      setMigratingItemId(itemId ?? null);
      return api.parsersForge.migrateProposal(id, {
        ...(itemId ? { item_id: itemId } : {}),
        use_pivt: pivtCanRun,
      });
    },
    onSuccess: (res, vars) => {
      queryClient.setQueryData<EtchProposalDetailResponse>(
        ['parsers-forge', 'proposal', vars.id],
        { proposal: res.proposal, items: res.items },
      );
      invalidateListQueries();
      toast({
        title: res.all_breaking_validated
          ? 'Migrations generated and validated'
          : 'Migration validation finished with issues',
        description: res.all_breaking_validated
          ? 'All breaking items passed validation and are ready to promote.'
          : 'One or more breaking items still need review or manual editing.',
      });
    },
    onError: (err) => {
      toast({
        title: 'Migration failed',
        description: err.message || 'Could not generate and validate query migrations.',
        variant: 'destructive',
      });
    },
    onSettled: () => {
      setMigratingItemId(null);
    },
  });

  const updateItemMutation = useMutation<
    EtchUpdateImpactItemQueryResponse,
    Error,
    { proposalId: string; itemId: string; proposedQuery: string }
  >({
    mutationFn: ({ proposalId: pId, itemId, proposedQuery }) =>
      api.parsersForge.updateImpactItemQuery(pId, itemId, { proposed_query: proposedQuery }),
    onSuccess: (res, vars) => {
      queryClient.setQueryData<EtchProposalDetailResponse>(
        ['parsers-forge', 'proposal', vars.proposalId],
        (prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((it) => (it.id === res.item.id ? res.item : it)),
              }
            : prev,
      );
      invalidateListQueries();
      setEditingItemId(null);
      setDraftQuery('');
      toast({
        title:
          res.item.validation_status === 'passed'
            ? 'Query saved and validated'
            : 'Query saved (validation failed)',
        description:
          res.item.validation_status === 'passed'
            ? `${res.item.object_name} passed all validation checks.`
            : res.item.validation_report?.errors[0] ||
              `${res.item.object_name} failed validation — inspect errors below.`,
        variant: res.item.validation_status === 'passed' ? 'default' : 'destructive',
      });
    },
    onError: (err) => {
      toast({
        title: 'Could not update query',
        description: err.message || 'Failed to save and re-validate the proposed query.',
        variant: 'destructive',
      });
    },
  });

  const approveMutation = useMutation<
    EtchApproveProposalResponse,
    Error,
    { id: string; force: boolean; applyMigrations: boolean }
  >({
    mutationFn: ({ id, force, applyMigrations }) =>
      api.parsersForge.approveProposal(
        id,
        force
          ? { apply_migrations: applyMigrations, force_promote_without_migrations: true }
          : { apply_migrations: true },
      ),
    onSuccess: (res, vars) => {
      queryClient.setQueryData<EtchProposalDetailResponse>(
        ['parsers-forge', 'proposal', vars.id],
        { proposal: res.proposal, items: res.items },
      );
      invalidateListQueries();
      toast({
        title: res.promoted ? 'Proposal approved and promoted' : 'Proposal updated',
        description:
          res.promoted_revision != null
            ? `${res.proposal.parser_name} is now live at rev ${res.promoted_revision}.`
            : `${res.proposal.parser_name} promotion recorded.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Approval failed',
        description: err.message || 'Could not approve and promote parser change proposal.',
        variant: 'destructive',
      });
    },
  });

  const rejectMutation = useMutation<
    EtchRejectProposalResponse,
    Error,
    { id: string; reason?: string }
  >({
    mutationFn: ({ id, reason }) =>
      api.parsersForge.rejectProposal(id, reason?.trim() ? { reason: reason.trim() } : {}),
    onSuccess: (res, vars) => {
      queryClient.setQueryData<EtchProposalDetailResponse>(
        ['parsers-forge', 'proposal', vars.id],
        (prev) => (prev ? { ...prev, proposal: res.proposal } : { proposal: res.proposal, items: [] }),
      );
      invalidateListQueries();
      setRejectDialogOpen(false);
      setRejectReason('');
      toast({
        title: 'Proposal rejected',
        description: `${res.proposal.parser_name} candidate change was rejected; prior parser remains live.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Reject failed',
        description: err.message || 'Could not reject proposal.',
        variant: 'destructive',
      });
    },
  });

  const rollbackMutation = useMutation<
    EtchRollbackProposalResponse,
    Error,
    { id: string; reason?: string }
  >({
    mutationFn: ({ id, reason }) =>
      api.parsersForge.rollbackProposal(id, reason?.trim() ? { reason: reason.trim() } : {}),
    onSuccess: (res, vars) => {
      queryClient.setQueryData<EtchProposalDetailResponse>(
        ['parsers-forge', 'proposal', vars.id],
        { proposal: res.proposal, items: res.items },
      );
      invalidateListQueries();
      setRollbackDialogOpen(false);
      setRollbackReason('');
      const failedItems =
        typeof res.items_failed === 'number'
          ? res.items_failed
          : res.items.filter((it) => it.apply_status === 'failed').length;
      const restoredClause =
        res.rolled_back_items > 0
          ? `restored ${res.rolled_back_items} migrated ${
              res.rolled_back_items === 1 ? 'query' : 'queries'
            }`
          : '';

      if (res.parser_rolled_back && failedItems === 0) {
        toast({
          title: 'Proposal rolled back',
          description: `${res.proposal.parser_name} reverted${
            restoredClause ? ` and ${restoredClause}` : ''
          }.`,
        });
      } else if (!res.parser_rolled_back && failedItems === 0) {
        toast({
          title: 'Partial rollback — parser not reverted',
          description: `${res.proposal.parser_name} could not be reverted to its prior revision${
            restoredClause ? ` (${restoredClause})` : ''
          }. Inspect revision history before retrying.`,
          variant: 'destructive',
        });
      } else if (res.parser_rolled_back && failedItems > 0) {
        toast({
          title: 'Rollback completed with item failures',
          description: `${res.proposal.parser_name} reverted${
            restoredClause ? ` and ${restoredClause}` : ''
          }, but ${failedItems} ${
            failedItems === 1 ? 'query' : 'queries'
          } failed to roll back. Review item errors below.`,
          variant: 'destructive',
        });
      } else {
        toast({
          title: 'Rollback incomplete',
          description: `${res.proposal.parser_name} was not reverted and ${failedItems} ${
            failedItems === 1 ? 'query' : 'queries'
          } failed to roll back${restoredClause ? ` (${restoredClause})` : ''}. Review item errors below.`,
          variant: 'destructive',
        });
      }
    },
    onError: (err) => {
      toast({
        title: 'Rollback failed',
        description: err.message || 'Could not roll back proposal.',
        variant: 'destructive',
      });
    },
  });

  const anyActionPending =
    migrateMutation.isPending ||
    updateItemMutation.isPending ||
    approveMutation.isPending ||
    rejectMutation.isPending ||
    rollbackMutation.isPending;

  const isPendingReview = proposal?.status === 'pending_review';
  const canRollback = proposal != null && isRollbackableStatus(proposal.status);

  const breakingItems = items.filter((i) => i.impact_severity === 'breaking');
  const validatedBreaking = breakingItems.filter(
    (i) => i.validation_status === 'passed' && Boolean(i.proposed_query?.trim()),
  );
  const unvalidatedBreaking = breakingItems.filter((i) => i.validation_status !== 'passed');
  const hasBlockingBreaking =
    unvalidatedBreaking.length > 0 ||
    (isLoading && (proposal?.breaking_count ?? 0) > 0);
  const approveDisabled =
    !proposal ||
    isLoading ||
    anyActionPending ||
    (hasBlockingBreaking && !forcePromoteWithoutMigrations);

  const groupedBySurface = SURFACE_ORDER.map((surface) => ({
    surface,
    items: items
      .filter((it) => it.object_type === surface)
      .sort((a, b) => SEVERITY_RANK[a.impact_severity] - SEVERITY_RANK[b.impact_severity]),
  })).filter((g) => g.items.length > 0);

  const footer = proposal ? (
    <div className="flex w-full flex-col gap-2.5">
      {isPendingReview && canManageProposals && hasBlockingBreaking && (
        <label className="flex items-center gap-2 text-[11.5px] text-amber-700 dark:text-amber-400 cursor-pointer select-none">
          <Checkbox
            data-testid="etch-force-promote-checkbox"
            checked={forcePromoteWithoutMigrations}
            disabled={anyActionPending}
            onCheckedChange={(checked) => setForcePromoteWithoutMigrations(checked === true)}
          />
          <span>
            {validatedBreaking.length > 0
              ? `Override gate: apply ${validatedBreaking.length} validated ${
                  validatedBreaking.length === 1 ? 'migration' : 'migrations'
                } and promote without migrating ${unvalidatedBreaking.length} unvalidated breaking ${
                  unvalidatedBreaking.length === 1 ? 'item' : 'items'
                }`
              : `Override gate: promote parser without migrating ${unvalidatedBreaking.length} unvalidated breaking ${
                  unvalidatedBreaking.length === 1 ? 'item' : 'items'
                }`}
          </span>
        </label>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2">
        {isPendingReview && canManageProposals && (
          <>
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid="etch-proposal-reject-btn"
              disabled={anyActionPending}
              onClick={() => setRejectDialogOpen(true)}
              className="h-7 text-[11.5px] mr-auto border-red-500/35 text-red-700 hover:bg-red-500/10 dark:text-red-400"
            >
              <XCircle className="w-3.5 h-3.5 mr-1.5" />
              Reject
            </Button>

            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid="etch-proposal-migrate-btn"
              disabled={anyActionPending}
              onClick={() => migrateMutation.mutate({ id: proposal.id })}
              className="h-7 text-[11.5px]"
            >
              {migrateMutation.isPending && migratingItemId === null ? (
                <LoadingIcon className="w-3 h-3 mr-1.5" />
              ) : (
                <Wrench className="w-3.5 h-3.5 mr-1.5" />
              )}
              {pivtCanRun ? 'Generate & Validate (pivt)' : 'Generate & Validate'}
            </Button>

            <Button
              type="button"
              size="sm"
              data-testid="etch-proposal-approve-btn"
              disabled={approveDisabled}
              onClick={() => {
                const force = hasBlockingBreaking && forcePromoteWithoutMigrations;
                approveMutation.mutate({
                  id: proposal.id,
                  force,
                  applyMigrations: !force || validatedBreaking.length > 0,
                });
              }}
              className="h-7 text-[11.5px]"
            >
              {approveMutation.isPending ? (
                <LoadingIcon className="w-3 h-3 mr-1.5" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5 mr-1.5" />
              )}
              Approve & Promote
            </Button>
          </>
        )}

        {canRollback && canManageProposals && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            data-testid="etch-proposal-rollback-btn"
            disabled={anyActionPending}
            onClick={() => setRollbackDialogOpen(true)}
            className="h-7 text-[11.5px] border-red-500/35 text-red-700 hover:bg-red-500/10 dark:text-red-400"
          >
            {rollbackMutation.isPending ? (
              <LoadingIcon className="w-3 h-3 mr-1.5" />
            ) : (
              <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
            )}
            Rollback parser & queries
          </Button>
        )}

        {((!isPendingReview && !canRollback) || !canManageProposals) && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onOpenChange(false)}
            className="h-7 text-[11.5px]"
          >
            Done
          </Button>
        )}
      </div>
    </div>
  ) : undefined;

  return (
    <>
      <DetailSheet
        open={open}
        onOpenChange={onOpenChange}
        size="xl"
        data-testid="etch-proposal-detail-sheet"
        breadcrumb={['Settings', 'nano/etch', 'Change Proposal']}
        icon={<Wrench className="w-4 h-4" />}
        title={
          proposal ? (
            <span className="font-mono">{proposal.parser_name}</span>
          ) : (
            'Parser Change Proposal'
          )
        }
        description={proposal?.change_reason || undefined}
        meta={
          proposal ? (
            <>
              <span>
                <span className="text-muted-foreground/80">metadata.log_source:</span>{' '}
                <span className="text-foreground">{proposal.source_type}</span>
              </span>
              <span>
                rev {proposal.prior_revision ?? '—'} →{' '}
                {proposal.promoted_revision != null
                  ? `rev ${proposal.promoted_revision}`
                  : 'candidate'}
              </span>
              <span>{formatEtchProposalTrigger(proposal.trigger_kind)}</span>
              <ProposalStatusBadge status={proposal.status} />
              <span>{formatUTCCompact(proposal.updated_at || proposal.created_at)}</span>
              {proposal.reviewed_by && (
                <span>
                  reviewed by {proposal.reviewed_by}
                  {proposal.reviewed_at ? ` · ${formatUTCCompact(proposal.reviewed_at)}` : ''}
                </span>
              )}
            </>
          ) : undefined
        }
        footer={footer}
        guardDirty={editingItemId !== null}
        discardTitle="Discard unsaved query edit?"
        discardDescription="You have an unsaved query edit in progress. Closing the panel will discard it."
      >
        {isLoading && !proposal ? (
          <div className="flex items-center justify-center py-12">
            <LoadingIcon className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : error && !proposal ? (
          <div className="rounded border border-red-500/30 bg-red-500/10 p-3 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 mt-0.5 shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="text-[12px] font-medium text-red-700 dark:text-red-400">
                Failed to load proposal details
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">{error.message}</div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={onRetry}
                className="h-7 text-[11px] mt-2"
              >
                Retry
              </Button>
            </div>
          </div>
        ) : proposal ? (
          <div className="space-y-5">
            {proposal.pivt_summary && (
              <div
                data-testid="etch-proposal-pivt-summary"
                className="rounded border border-border bg-accent/35 px-3 py-2.5 flex items-start gap-2.5"
              >
                <ShieldCheck className="w-4 h-4 text-primary mt-0.5 shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-muted-foreground">
                    pivt summary
                  </div>
                  <p className="mt-0.5 text-[12px] text-foreground leading-relaxed">
                    {proposal.pivt_summary}
                  </p>
                </div>
              </div>
            )}

            <FieldDiffSection diff={proposal.field_diff} />

            <section aria-label="Impacted content" className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-[10px] font-medium uppercase tracking-[0.12em] text-muted-foreground">
                  Impacted content
                </h3>
                <span className="font-mono text-[10.5px] text-muted-foreground">
                  {items.length} {items.length === 1 ? 'item' : 'items'} · {proposal.breaking_count}{' '}
                  breaking · {proposal.beneficial_count} unblocked
                </span>
              </div>

              {isLoading ? (
                <div className="flex items-center gap-2 py-6 justify-center text-[11.5px] text-muted-foreground">
                  <LoadingIcon className="w-4 h-4" />
                  <span>Loading impacted queries…</span>
                </div>
              ) : error ? (
                <div className="rounded border border-red-500/30 bg-red-500/10 p-3 flex items-center justify-between gap-2">
                  <span className="text-[11.5px] text-red-700 dark:text-red-400">
                    Could not load impacted items: {error.message}
                  </span>
                  <Button type="button" size="sm" variant="outline" onClick={onRetry} className="h-7 text-[11px]">
                    Retry
                  </Button>
                </div>
              ) : groupedBySurface.length === 0 ? (
                <div className="rounded border border-border bg-background/50 px-3 py-4 text-center text-[11.5px] text-muted-foreground">
                  No downstream queries reference the changed fields.
                </div>
              ) : (
                <div className="space-y-4">
                  {groupedBySurface.map(({ surface, items: surfaceItems }) => (
                    <div key={surface} className="space-y-2">
                      <div className="flex items-center justify-between border-b border-border/60 pb-1">
                        <span className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-muted-foreground">
                          {SURFACE_PLURAL_LABELS[surface]}
                        </span>
                        <span className="font-mono text-[10.5px] text-muted-foreground">
                          {surfaceItems.length}
                        </span>
                      </div>

                      {surfaceItems.map((item) => {
                        const isEditing = editingItemId === item.id;
                        const rewriteLabel = formatRewriteSource(item.rewrite_source);
                        const applyMeta = formatApplyStatus(item.apply_status);
                        const report = item.validation_report;

                        return (
                          <div
                            key={item.id}
                            data-testid={`etch-impact-item-${item.id}`}
                            className="rounded border border-border bg-background/50 p-3 space-y-2.5"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="rounded border border-border bg-muted/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                                    {SURFACE_LABELS[item.object_type]}
                                  </span>
                                  <span className="text-[12.5px] font-medium text-foreground">
                                    {item.object_name}
                                  </span>
                                  {item.sub_object_id && (
                                    <span className="font-mono text-[10.5px] text-muted-foreground">
                                      ({item.sub_object_id})
                                    </span>
                                  )}
                                  {item.impact_severity === 'breaking' ? (
                                    <span className="inline-flex items-center rounded border border-red-500/35 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-red-700 dark:text-red-400">
                                      Breaking
                                    </span>
                                  ) : item.impact_severity === 'beneficial' ? (
                                    <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                                      Unblocked
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                                      Informational
                                    </span>
                                  )}
                                  {rewriteLabel && (
                                    <span className="inline-flex items-center rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                                      {rewriteLabel}
                                    </span>
                                  )}
                                  {applyMeta && (
                                    <span
                                      className={cn(
                                        'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px]',
                                        applyMeta.className,
                                      )}
                                    >
                                      {applyMeta.label}
                                    </span>
                                  )}
                                </div>

                                {item.affected_fields.length > 0 && (
                                  <div className="flex flex-wrap items-center gap-1">
                                    <span className="font-mono text-[10px] text-muted-foreground">
                                      Fields:
                                    </span>
                                    {item.affected_fields.map((field) => (
                                      <code
                                        key={field}
                                        className="rounded border border-border/70 bg-muted/40 px-1 py-0.5 font-mono text-[10px] text-foreground/90"
                                      >
                                        {field}
                                      </code>
                                    ))}
                                  </div>
                                )}
                              </div>

                              {isPendingReview && canManageProposals && !isEditing && (
                                <div className="flex shrink-0 items-center gap-1.5">
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="outline"
                                    data-testid={`etch-item-edit-btn-${item.id}`}
                                    disabled={anyActionPending}
                                    onClick={() => {
                                      setEditingItemId(item.id);
                                      setDraftQuery(item.proposed_query ?? item.original_query);
                                    }}
                                    className="h-6 px-2 text-[10.5px]"
                                  >
                                    <Pencil className="w-3 h-3 mr-1" />
                                    Edit query
                                  </Button>
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="outline"
                                    data-testid={`etch-item-rerun-btn-${item.id}`}
                                    disabled={anyActionPending}
                                    onClick={() =>
                                      migrateMutation.mutate({
                                        id: proposal.id,
                                        itemId: item.id,
                                      })
                                    }
                                    className="h-6 px-2 text-[10.5px]"
                                  >
                                    {migrateMutation.isPending && migratingItemId === item.id ? (
                                      <LoadingIcon className="w-3 h-3 mr-1" />
                                    ) : (
                                      <RefreshCw className="w-3 h-3 mr-1" />
                                    )}
                                    Re-validate
                                  </Button>
                                </div>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-2 pt-0.5">
                              {item.validation_status === 'passed' ? (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                  Validation: PASS
                                  {report ? ` (${report.live_exec_ms}ms)` : ''}
                                  {report && report.live_row_count != null
                                    ? ` · ${report.live_row_count} rows`
                                    : ''}
                                </span>
                              ) : item.validation_status === 'failed' ? (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-red-700 dark:text-red-400">
                                  <XCircle className="w-3.5 h-3.5 shrink-0" />
                                  Validation: FAIL
                                  {report && report.live_exec_ms > 0
                                    ? ` (${report.live_exec_ms}ms)`
                                    : ''}
                                </span>
                              ) : item.validation_status === 'skipped' ? (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground">
                                  Validation: Skipped
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-amber-700 dark:text-amber-400">
                                  <Clock className="w-3.5 h-3.5 shrink-0" />
                                  Unvalidated
                                </span>
                              )}

                              {report && <ValidationReportPills report={report} />}
                            </div>

                            {item.rewrite_rationale && (
                              <div className="text-[11px] text-muted-foreground">
                                {item.rewrite_rationale}
                              </div>
                            )}

                            {report && report.errors.length > 0 && (
                              <div className="space-y-1 rounded border border-red-500/25 bg-red-500/5 px-2.5 py-1.5">
                                {report.errors.map((errLine, idx) => (
                                  <div
                                    key={idx}
                                    className="font-mono text-[10.5px] text-red-700 dark:text-red-400"
                                  >
                                    {errLine}
                                  </div>
                                ))}
                              </div>
                            )}

                            {item.apply_error && (
                              <div className="rounded border border-red-500/25 bg-red-500/5 px-2.5 py-1.5 font-mono text-[10.5px] text-red-700 dark:text-red-400">
                                Apply error: {item.apply_error}
                              </div>
                            )}

                            {report && report.warnings.length > 0 && (
                              <div className="space-y-1 rounded border border-amber-500/30 bg-amber-500/5 px-2.5 py-1.5">
                                {report.warnings.map((warnLine, idx) => (
                                  <div
                                    key={idx}
                                    className="font-mono text-[10.5px] text-amber-800 dark:text-amber-300"
                                  >
                                    {warnLine}
                                  </div>
                                ))}
                              </div>
                            )}

                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5 pt-1">
                              <div className="min-w-0 space-y-1">
                                <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                                  Before (current <Term id="npl">nPL</Term>)
                                </div>
                                <pre className="overflow-x-auto rounded border border-border bg-card/70 p-2 font-mono text-[11px] leading-relaxed text-foreground/90 whitespace-pre-wrap break-all">
                                  {item.original_query}
                                </pre>
                              </div>

                              <div className="min-w-0 space-y-1">
                                <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                                  After (proposed nPL)
                                </div>
                                {isEditing ? (
                                  <div className="space-y-2">
                                    <Textarea
                                      data-testid={`etch-item-query-editor-${item.id}`}
                                      aria-label={`Proposed nPL query for ${item.object_name}`}
                                      value={draftQuery}
                                      onChange={(e) => setDraftQuery(e.target.value)}
                                      disabled={updateItemMutation.isPending}
                                      className="font-mono text-[11px] min-h-[84px] bg-card"
                                    />
                                    <div className="flex items-center justify-end gap-1.5">
                                      <Button
                                        type="button"
                                        size="sm"
                                        variant="outline"
                                        disabled={updateItemMutation.isPending}
                                        onClick={() => {
                                          setEditingItemId(null);
                                          setDraftQuery('');
                                        }}
                                        className="h-6 px-2 text-[10.5px]"
                                      >
                                        Cancel
                                      </Button>
                                      <Button
                                        type="button"
                                        size="sm"
                                        data-testid={`etch-item-save-btn-${item.id}`}
                                        disabled={
                                          updateItemMutation.isPending || !draftQuery.trim()
                                        }
                                        onClick={() =>
                                          updateItemMutation.mutate({
                                            proposalId: proposal.id,
                                            itemId: item.id,
                                            proposedQuery: draftQuery,
                                          })
                                        }
                                        className="h-6 px-2 text-[10.5px]"
                                      >
                                        {updateItemMutation.isPending ? (
                                          <LoadingIcon className="w-3 h-3 mr-1" />
                                        ) : (
                                          <CheckCircle2 className="w-3 h-3 mr-1" />
                                        )}
                                        Save & Re-validate
                                      </Button>
                                    </div>
                                  </div>
                                ) : (
                                  <pre
                                    className={cn(
                                      'overflow-x-auto rounded border p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all',
                                      item.proposed_query
                                        ? 'border-emerald-500/25 bg-emerald-500/5 text-foreground'
                                        : 'border-border bg-card/40 text-muted-foreground italic',
                                    )}
                                  >
                                    {item.proposed_query || 'No rewrite generated yet'}
                                  </pre>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : null}
      </DetailSheet>

      <ConfirmDialog
        open={rejectDialogOpen}
        onOpenChange={setRejectDialogOpen}
        title="Reject parser change proposal?"
        description={
          proposal ? (
            <>
              Rejecting this candidate leaves{' '}
              <span className="font-mono text-foreground font-medium">
                {proposal.parser_name}
              </span>{' '}
              on its current live revision and discards any staged query rewrites.
            </>
          ) : undefined
        }
        variant="danger"
        confirmLabel="Reject proposal"
        loading={rejectMutation.isPending}
        onConfirm={() => {
          if (proposal) {
            rejectMutation.mutate({ id: proposal.id, reason: rejectReason });
          }
        }}
      >
        <div className="space-y-1.5">
          <label
            htmlFor="etch-reject-reason"
            className="text-[11px] font-medium text-muted-foreground"
          >
            Reason (optional)
          </label>
          <Textarea
            id="etch-reject-reason"
            data-testid="etch-reject-reason-input"
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            placeholder="Why is this parser change being rejected?"
            className="min-h-[64px] text-[11.5px]"
          />
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={rollbackDialogOpen}
        onOpenChange={setRollbackDialogOpen}
        title="Roll back parser and migrated queries?"
        description={
          proposal ? (
            <>
              This reverts{' '}
              <span className="font-mono text-foreground font-medium">
                {proposal.parser_name}
              </span>{' '}
              to its prior revision and restores every downstream query that was migrated by this
              proposal.
            </>
          ) : undefined
        }
        variant="danger"
        confirmLabel="Roll back"
        loading={rollbackMutation.isPending}
        onConfirm={() => {
          if (proposal) {
            rollbackMutation.mutate({ id: proposal.id, reason: rollbackReason });
          }
        }}
      >
        <div className="space-y-1.5">
          <label
            htmlFor="etch-rollback-reason"
            className="text-[11px] font-medium text-muted-foreground"
          >
            Reason (optional)
          </label>
          <Textarea
            id="etch-rollback-reason"
            data-testid="etch-rollback-reason-input"
            value={rollbackReason}
            onChange={(e) => setRollbackReason(e.target.value)}
            placeholder="Why is this promotion being rolled back?"
            className="min-h-[64px] text-[11.5px]"
          />
        </div>
      </ConfirmDialog>
    </>
  );
}

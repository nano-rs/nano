// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  History,
  Pencil,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Wrench,
  XCircle,
} from 'lucide-react';
import { useAuth } from '@/contexts/AuthContext';
import { api } from '@/lib/api';
import {
  formatEtchProposalTrigger,
  type EtchApproveProposalResponse,
  type EtchChangeProposal,
  type EtchFieldDiff,
  type EtchHuntLeftUnchanged,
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
import { CodeBlock } from '@/components/ui/code-block';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';
import { Textarea } from '@/components/ui/textarea';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { Notice } from '@/components/ui/notice';
import { StatusText, type StatusTone } from '@/components/ui/status-text';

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
  tone: StatusTone;
} {
  switch (status) {
    case 'pending_review':
      return {
        label: 'Pending review',
        tone: 'warning',
      };
    case 'auto_migrating':
      return {
        label: 'Auto-migrating',
        tone: 'info',
      };
    case 'promoted_pivt_auto':
      return {
        label: 'Auto-migrated (pivt)',
        tone: 'success',
      };
    case 'promoted_after_review':
      return {
        label: 'Promoted',
        tone: 'success',
      };
    case 'promoted_auto':
      return {
        label: 'Auto-promoted',
        tone: 'success',
      };
    case 'rejected':
      return {
        label: 'Rejected',
        tone: 'danger',
      };
    case 'rolled_back':
      return {
        label: 'Rolled back',
        tone: 'warning',
      };
    case 'superseded':
      return {
        label: 'Superseded',
        tone: 'neutral',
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
  return <StatusText tone={meta.tone}>{meta.label}</StatusText>;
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
  tone: StatusTone;
} | null {
  switch (status) {
    case 'applied':
      return {
        label: 'Applied',
        tone: 'success',
      };
    case 'rolled_back':
      return {
        label: 'Rolled back',
        tone: 'warning',
      };
    case 'failed':
      return {
        label: 'Apply failed',
        tone: 'danger',
      };
    case 'skipped':
      return {
        label: 'Skipped',
        tone: 'neutral',
      };
    default:
      return null;
  }
}

/** What to tell someone whose role hides log sources about the hunts a parser change skipped. */
function huntsLeftText(hunts: EtchHuntLeftUnchanged[] | undefined): string {
  if (!hunts?.length) return '';
  const names = hunts.map((h) => h.name).join(', ');
  return ` Not updated: ${hunts.length === 1 ? 'hunt' : 'hunts'} ${names}. Ask someone with access to every log source to update ${hunts.length === 1 ? 'it' : 'them'}.`;
}

function ValidationCheckPill({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 text-[11px] font-medium',
        ok ? 'text-success' : 'text-destructive',
      )}
    >
      {ok ? (
        <CheckCircle2 className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
      ) : (
        <XCircle className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
      )}
      {label}
    </span>
  );
}

function ValidationReportPills({ report }: { report: EtchValidationReport }) {
  const shapeOk = report.sample_check_ok && report.realtime_compat_ok && report.projection_ok;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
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
        <SectionLabel as="h3">Field diff</SectionLabel>
        <span className="text-[11px] text-muted-foreground tabular-nums">
          {diff.samples_compared} {diff.samples_compared === 1 ? 'sample' : 'samples'} compared
        </span>
      </div>

      {isEmpty ? (
        <div className="text-[12px] text-muted-foreground">
          No field-level diff changes recorded for this proposal.
        </div>
      ) : (
        <div className="space-y-2.5">
          {diff.added_fields.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {diff.added_fields.map((field) => (
                <span
                  key={`add-${field}`}
                  className="inline-flex items-center font-mono text-[11px] text-success"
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
                  className="inline-flex items-center font-mono text-[11px] text-destructive"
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
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-warning"
                >
                  <span>{moved.old_path}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" strokeWidth={1.5} />
                  <span className="font-semibold">{moved.new_path}</span>
                  <span className="text-[11px] opacity-80 tabular-nums">
                    ({Math.round(moved.confidence * 100)}%, {moved.sample_matches})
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
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-primary"
                >
                  <span>{tc.path}:</span>
                  <span>{tc.old_type}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" strokeWidth={1.5} />
                  <span className="font-semibold">{tc.new_type}</span>
                </span>
              ))}

              {diff.class_uid_changes.map((cc, idx) => (
                <span
                  key={`class-${cc.old_class_uid}-${cc.new_class_uid}-${idx}`}
                  className={cn(
                    'inline-flex items-center gap-1 font-mono text-[11px]',
                    cc.is_base_event_recovery
                      ? 'text-success'
                      : 'text-warning',
                  )}
                >
                  <span>class_uid {cc.old_class_uid}</span>
                  <ArrowRight className="w-3 h-3 shrink-0" strokeWidth={1.5} />
                  <span className="font-semibold">{cc.new_class_uid}</span>
                  {cc.is_base_event_recovery && (
                    <span className="font-sans text-[11px] opacity-85 ml-1">Base Event recovery</span>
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
  const { user, hasPermission } = useAuth();
  const canViewParsers = hasPermission('parsers:view');
  const queryClient = useQueryClient();

  const [editingItemId, setEditingItemId] = useState<string | null>(null);
  const [draftQuery, setDraftQuery] = useState('');
  const [forcePromoteWithoutMigrations, setForcePromoteWithoutMigrations] = useState(false);
  const [rejectDialogOpen, setRejectDialogOpen] = useState(false);
  const [rejectReason, setRejectReason] = useState('');
  const [rollbackDialogOpen, setRollbackDialogOpen] = useState(false);
  const [rollbackReason, setRollbackReason] = useState('');
  const [migratingItemId, setMigratingItemId] = useState<string | null>(null);
  const [migrateProgress, setMigrateProgress] = useState<string | null>(null);
  const [migrateStartedAt, setMigrateStartedAt] = useState<number | null>(null);
  const [migrateElapsedSec, setMigrateElapsedSec] = useState(0);
  const migrateAbortRef = useRef<AbortController | null>(null);

  const proposalId = proposal?.id ?? null;

  useEffect(() => {
    return () => {
      migrateAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (migrateStartedAt === null) {
      setMigrateElapsedSec(0);
      return;
    }
    setMigrateElapsedSec(Math.floor((Date.now() - migrateStartedAt) / 1000));
    const timer = window.setInterval(() => {
      setMigrateElapsedSec(Math.floor((Date.now() - migrateStartedAt) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [migrateStartedAt]);

  useEffect(() => {
    setEditingItemId(null);
    setDraftQuery('');
    setForcePromoteWithoutMigrations(false);
    setRejectDialogOpen(false);
    setRejectReason('');
    setRollbackDialogOpen(false);
    setRollbackReason('');
    setMigratingItemId(null);
    setMigrateProgress(null);
    setMigrateStartedAt(null);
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
      migrateAbortRef.current?.abort();
      const ctrl = new AbortController();
      migrateAbortRef.current = ctrl;
      setMigratingItemId(itemId ?? null);
      setMigrateProgress('Preparing query migrations…');
      setMigrateStartedAt(Date.now());
      return api.parsersForge.migrateProposal(
        id,
        {
          ...(itemId ? { item_id: itemId } : {}),
          use_pivt: pivtCanRun,
        },
        {
          signal: ctrl.signal,
          onProgress: (p) => {
            if (p.message) setMigrateProgress(p.message);
          },
        },
      );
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
        description:
          (res.all_breaking_validated
            ? 'All breaking items passed validation and are ready to promote.'
            : 'One or more breaking items still need review or manual editing.') +
          huntsLeftText(res.hunts_left_unchanged),
      });
    },
    onError: (err) => {
      if ((err as { code?: string }).code === 'ABORTED') return;
      toast({
        title: 'Migration failed',
        description: err.message || 'Could not generate and validate query migrations.',
        variant: 'destructive',
      });
    },
    onSettled: () => {
      setMigratingItemId(null);
      setMigrateProgress(null);
      setMigrateStartedAt(null);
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
              `${res.item.object_name} failed validation. See the errors below.`,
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
          (res.promoted_revision != null
            ? `${res.proposal.parser_name} is now live at rev ${res.promoted_revision}.`
            : `${res.proposal.parser_name} promotion recorded.`) + huntsLeftText(res.hunts_left_unchanged),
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

      if (res.parser_rolled_back && res.hunts_left_unchanged?.length) {
        toast({
          title: 'Parser rolled back, hunts not restored',
          description: `${res.proposal.parser_name} reverted${
            restoredClause ? ` and ${restoredClause}` : ''
          }.${huntsLeftText(res.hunts_left_unchanged)}`,
        });
      } else if (res.parser_rolled_back && failedItems === 0) {
        toast({
          title: 'Proposal rolled back',
          description: `${res.proposal.parser_name} reverted${
            restoredClause ? ` and ${restoredClause}` : ''
          }.`,
        });
      } else if (!res.parser_rolled_back && failedItems === 0) {
        toast({
          title: 'Partial rollback: parser not reverted',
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

  // The server skips these for someone whose role hides log sources, so they do not block approval.
  const skipsHunts = user?.source_restricted === true && (hasPermission('hunts:manage') || hasPermission('settings:system'));
  const isSkippedHunt = (i: EtchImpactItem) => skipsHunts && i.object_type === 'hunt';
  const breakingItems = items.filter((i) => i.impact_severity === 'breaking' && !isSkippedHunt(i));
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
      {migrateMutation.isPending && (
        <div
          data-testid="etch-migrate-progress"
          className="flex items-center gap-2 text-[11.5px] text-muted-foreground tabular-nums"
        >
          <LoadingIcon variant="parse" className="w-3.5 h-3.5 shrink-0" />
          <span className="truncate">{migrateProgress ?? 'Generating & validating query migrations…'}</span>
          <span className="font-mono shrink-0">{migrateElapsedSec}s</span>
        </div>
      )}
      {isPendingReview && canManageProposals && hasBlockingBreaking && (
        <label className="flex items-center gap-2 text-[11.5px] text-warning cursor-pointer select-none">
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
              className="h-8 text-[12px] mr-auto border-destructive/35 text-destructive hover:bg-destructive/10"
            >
              <XCircle className="w-3.5 h-3.5 mr-1.5" strokeWidth={1.5} />
              Reject
            </Button>

            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid="etch-proposal-migrate-btn"
              disabled={anyActionPending}
              onClick={() => migrateMutation.mutate({ id: proposal.id })}
              className="h-8 text-[12px]"
            >
              {migrateMutation.isPending && migratingItemId === null ? (
                <LoadingIcon variant="parse" className="w-3 h-3 mr-1.5" />
              ) : (
                <Wrench className="w-3.5 h-3.5 mr-1.5" strokeWidth={1.5} />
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
              className="h-8 text-[12px]"
            >
              {approveMutation.isPending ? (
                <LoadingIcon variant="parse" className="w-3 h-3 mr-1.5" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5 mr-1.5" strokeWidth={1.5} />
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
            className="h-8 text-[12px] border-destructive/35 text-destructive hover:bg-destructive/10"
          >
            {rollbackMutation.isPending ? (
              <LoadingIcon variant="parse" className="w-3 h-3 mr-1.5" />
            ) : (
              <RotateCcw className="w-3.5 h-3.5 mr-1.5" strokeWidth={1.5} />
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
            className="h-8 text-[12px]"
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
        breadcrumb={['Settings', 'nano/etch', 'Change proposal']}
        icon={<Wrench className="w-4 h-4" />}
        title={
          proposal ? (
            <span className="font-mono">{proposal.parser_name}</span>
          ) : (
            'Parser change proposal'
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
                rev {proposal.prior_revision ?? '-'} →{' '}
                {proposal.promoted_revision != null
                  ? `rev ${proposal.promoted_revision}`
                  : 'candidate'}
              </span>
              <span>{formatEtchProposalTrigger(proposal.trigger_kind)}</span>
              <ProposalStatusBadge status={proposal.status} />
              <span>{formatUTCCompact(proposal.updated_at || proposal.created_at)}</span>
              {proposal.reviewed_by && (
                <span>reviewed by {proposal.reviewed_by}</span>
              )}
              {proposal.reviewed_by && proposal.reviewed_at && (
                <span>{formatUTCCompact(proposal.reviewed_at)}</span>
              )}
              {canViewParsers && (
                <Link
                  to={
                    proposal.promoted_revision != null
                      ? `/ingestion/log-sources?etch_parser=${encodeURIComponent(proposal.parser_name)}&revision=${proposal.promoted_revision}`
                      : `/ingestion/log-sources?etch_parser=${encodeURIComponent(proposal.parser_name)}`
                  }
                  onClick={() => onOpenChange(false)}
                  data-testid="etch-proposal-view-revisions"
                  className="inline-flex items-center gap-1 text-primary hover:underline"
                >
                  <History className="w-3 h-3" strokeWidth={1.5} />
                  View parser revisions
                </Link>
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
            <LoadingIcon variant="parse" className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : error && !proposal ? (
          <Notice
            tone="danger"
            title="Failed to load proposal details"
            icon={<AlertTriangle className="h-4 w-4" strokeWidth={1.5} />}
            actions={
              <Button type="button" size="sm" variant="outline" onClick={onRetry} className="h-8 text-[12px]">
                Retry
              </Button>
            }
          >
            {error.message}
          </Notice>
        ) : proposal ? (
          <div className="space-y-5">
            {proposal.pivt_summary && (
              <div data-testid="etch-proposal-pivt-summary">
                <SectionLabel as="div">pivt summary</SectionLabel>
                <p className="mt-0.5 text-[12px] text-foreground leading-relaxed">
                  {proposal.pivt_summary}
                </p>
              </div>
            )}

            <FieldDiffSection diff={proposal.field_diff} />

            <section aria-label="Impacted content" className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SectionLabel as="h3">Impacted content</SectionLabel>
                <div className="flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground tabular-nums">
                  <span>{items.length} {items.length === 1 ? 'item' : 'items'}</span>
                  <span>{proposal.breaking_count} breaking</span>
                  <span>{proposal.beneficial_count} unblocked</span>
                </div>
              </div>

              {isLoading ? (
                <div className="flex items-center gap-2 py-6 justify-center text-[11.5px] text-muted-foreground">
                  <LoadingIcon variant="parse" className="w-4 h-4" />
                  <span>Loading impacted queries…</span>
                </div>
              ) : error ? (
                <Notice
                  tone="danger"
                  actions={
                    <Button type="button" size="sm" variant="outline" onClick={onRetry} className="h-8 text-[12px]">
                      Retry
                    </Button>
                  }
                >
                  Could not load impacted items: {error.message}
                </Notice>
              ) : groupedBySurface.length === 0 ? (
                <div className="py-4 text-center text-[12px] text-muted-foreground">
                  No downstream queries reference the changed fields.
                </div>
              ) : (
                <div className="space-y-4">
                  {groupedBySurface.map(({ surface, items: surfaceItems }) => (
                    <div key={surface} className="space-y-2">
                      <div className="flex items-center justify-between border-b border-border/60 pb-1">
                        <SectionLabel as="div">{SURFACE_PLURAL_LABELS[surface]}</SectionLabel>
                        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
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
                            className="border-b border-border/60 py-3 last:border-b-0 space-y-2.5"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                                  <span className="text-[11px] text-muted-foreground">
                                    {SURFACE_LABELS[item.object_type]}
                                  </span>
                                  <span className="text-[12.5px] font-medium text-foreground">
                                    {item.object_name}
                                  </span>
                                  {item.sub_object_id && (
                                    <span className="font-mono text-[11px] text-muted-foreground">
                                      ({item.sub_object_id})
                                    </span>
                                  )}
                                  {item.impact_severity === 'breaking' ? (
                                    <StatusText tone="danger">Breaking</StatusText>
                                  ) : item.impact_severity === 'beneficial' ? (
                                    <StatusText tone="success">Unblocked</StatusText>
                                  ) : (
                                    <StatusText>Informational</StatusText>
                                  )}
                                  {rewriteLabel && (
                                    <span className="text-[11px] text-muted-foreground">
                                      {rewriteLabel}
                                    </span>
                                  )}
                                  {applyMeta && (
                                    <StatusText tone={applyMeta.tone}>{applyMeta.label}</StatusText>
                                  )}
                                </div>

                                {item.affected_fields.length > 0 && (
                                  <div className="flex flex-wrap items-center gap-1">
                                    <span className="text-[11px] text-muted-foreground">
                                      Fields:
                                    </span>
                                    {item.affected_fields.map((field) => (
                                      <code
                                        key={field}
                                        className="mr-1.5 font-mono text-[11px] text-foreground/90"
                                      >
                                        {field}
                                      </code>
                                    ))}
                                  </div>
                                )}
                              </div>

                              {isPendingReview && isSkippedHunt(item) && (
                                <span className="text-[11px] text-muted-foreground">
                                  Someone with access to every log source needs to update this hunt.
                                </span>
                              )}
                              {isPendingReview && canManageProposals && !isEditing && !isSkippedHunt(item) && (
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
                                    className="h-6 px-2 text-[11px]"
                                  >
                                    <Pencil className="w-3 h-3 mr-1" strokeWidth={1.5} />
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
                                    className="h-6 px-2 text-[11px]"
                                  >
                                    {migrateMutation.isPending && migratingItemId === item.id ? (
                                      <LoadingIcon variant="parse" className="w-3 h-3 mr-1" />
                                    ) : (
                                      <RefreshCw className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                    )}
                                    Re-validate
                                  </Button>
                                </div>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-2 pt-0.5">
                              {item.validation_status === 'passed' ? (
                                <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-success tabular-nums">
                                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                                  <span>
                                    Validation: PASS
                                    {report ? ` (${report.live_exec_ms}ms)` : ''}
                                  </span>
                                  {report && report.live_row_count != null && (
                                    <span className="font-mono text-[11px] font-normal text-muted-foreground">
                                      {report.live_row_count} rows
                                    </span>
                                  )}
                                </span>
                              ) : item.validation_status === 'failed' ? (
                                <span className="inline-flex items-center gap-1 text-[11px] font-medium text-destructive tabular-nums">
                                  <XCircle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                                  Validation: FAIL
                                  {report && report.live_exec_ms > 0
                                    ? ` (${report.live_exec_ms}ms)`
                                    : ''}
                                </span>
                              ) : item.validation_status === 'skipped' ? (
                                <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                                  Validation: Skipped
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-[11px] text-warning">
                                  <Clock className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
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
                              <div className="space-y-1 rounded-sm border border-destructive/25 bg-destructive/5 px-2.5 py-1.5">
                                {report.errors.map((errLine, idx) => (
                                  <div
                                    key={idx}
                                    className="font-mono text-[11px] text-destructive"
                                  >
                                    {errLine}
                                  </div>
                                ))}
                              </div>
                            )}

                            {item.apply_error && (
                              <div className="rounded-sm border border-destructive/25 bg-destructive/5 px-2.5 py-1.5 font-mono text-[11px] text-destructive">
                                {item.apply_status === 'skipped' ? 'Skipped' : 'Apply error'}: {item.apply_error}
                              </div>
                            )}

                            {report && report.warnings.length > 0 && (
                              <div className="space-y-1 rounded-sm border border-warning/30 bg-warning/5 px-2.5 py-1.5">
                                {report.warnings.map((warnLine, idx) => (
                                  <div
                                    key={idx}
                                    className="font-mono text-[11px] text-warning"
                                  >
                                    {warnLine}
                                  </div>
                                ))}
                              </div>
                            )}

                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5 pt-1">
                              <div className="min-w-0 space-y-1">
                                <SectionLabel as="div">
                                  Before (current <Term id="npl">nPL</Term>)
                                </SectionLabel>
                                <CodeBlock
                                  language="npl"
                                  code={item.original_query}
                                  copyable
                                  copyLabel="Copy original nPL query"
                                  maxHeightClassName="max-h-48"
                                  preClassName="rounded-sm bg-card/70 p-2 leading-relaxed"
                                />
                              </div>

                              <div className="min-w-0 space-y-1">
                                <SectionLabel as="div">After (proposed nPL)</SectionLabel>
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
                                        className="h-6 px-2 text-[11px]"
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
                                        className="h-6 px-2 text-[11px]"
                                      >
                                        {updateItemMutation.isPending ? (
                                          <LoadingIcon variant="parse" className="w-3 h-3 mr-1" />
                                        ) : (
                                          <CheckCircle2 className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                        )}
                                        Save & Re-validate
                                      </Button>
                                    </div>
                                  </div>
                                ) : item.proposed_query ? (
                                  <CodeBlock
                                    language="npl"
                                    code={item.proposed_query}
                                    copyable
                                    copyLabel="Copy proposed nPL query"
                                    maxHeightClassName="max-h-48"
                                    preClassName="rounded-sm border-success/25 bg-success/5 p-2 leading-relaxed"
                                  />
                                ) : (
                                  <div className="rounded-sm border border-border bg-card/40 p-2 font-mono text-[11px] leading-relaxed text-muted-foreground italic">
                                    No rewrite generated yet
                                  </div>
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

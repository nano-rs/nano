// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared immutable PostgreSQL revision history & rollback drawer for Etch parsers (`NAN-6185`).
 *
 * Used by both `LogSources.tsx` (fleet-level deep-link & standalone auto-forged parsers)
 * and `OcsfForgePanel.tsx` (Log Source Detail `?tab=forge` workbench).
 */

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ExternalLink, RotateCcw } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { CodeBlock } from '@/components/ui/code-block';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { StatusText } from '@/components/ui/status-text';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { ForgeRevisionItem, ForgeRollbackResponse } from '@/lib/api/parsers-forge';

function formatIsoTimestamp(iso?: string | null): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return iso;
  }
}

export interface EtchRevisionsSheetProps {
  parserName: string | null;
  /** Optional revision number to auto-expand once revisions load (e.g. from deep-link `?revision=`). */
  initialRevision?: number | null;
  /** Auto-expand `current_revision` when opened without an explicit `initialRevision`. */
  autoExpandCurrent?: boolean;
  onClose: () => void;
  canEdit: boolean;
  /** Optional callback to load a revision's YAML into the Forge workbench editor. */
  onLoadDraft?: (rev: ForgeRevisionItem) => void;
  /** Optional callback invoked after a successful rollback. */
  onRolledBack?: (res: ForgeRollbackResponse) => void;
  /** Optional matching LogSource ID so the drawer can offer a 1-click "Open log source" link. */
  matchingLogSource?: { id: string; name: string } | null;
}

export function EtchRevisionsSheet({
  parserName,
  initialRevision = null,
  autoExpandCurrent = false,
  onClose,
  canEdit,
  onLoadDraft,
  onRolledBack,
  matchingLogSource = null,
}: EtchRevisionsSheetProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [expandedRevision, setExpandedRevision] = useState<number | null>(null);
  const [autoExpandedForKey, setAutoExpandedForKey] = useState<string | null>(null);

  const revisionsQuery = useQuery({
    queryKey: ['parsers-forge-revisions', parserName],
    queryFn: () => api.parsersForge.revisions(parserName!),
    enabled: parserName !== null,
  });

  // Reset expansion state whenever the target parser closes or switches to a different parser.
  useEffect(() => {
    setExpandedRevision(null);
    setAutoExpandedForKey(null);
  }, [parserName]);

  // Auto-expand requested deep-link revision (or current_revision) once data arrives.
  useEffect(() => {
    if (!parserName || !revisionsQuery.data) return;
    const key = `${parserName}::${initialRevision ?? 'auto'}`;
    if (autoExpandedForKey === key) return;
    const revisions = revisionsQuery.data.revisions;
    if (revisions.length === 0) return;
    if (initialRevision != null && revisions.some((r) => r.revision === initialRevision)) {
      setExpandedRevision(initialRevision);
      setAutoExpandedForKey(key);
    } else if (autoExpandCurrent || initialRevision != null) {
      const target = revisionsQuery.data.current_revision ?? revisions[0]?.revision ?? null;
      setExpandedRevision(target);
      setAutoExpandedForKey(key);
    }
  }, [parserName, initialRevision, autoExpandCurrent, revisionsQuery.data, autoExpandedForKey]);

  const rollbackMutation = useMutation({
    mutationFn: ({ targetParser, revision }: { targetParser: string; revision: number }) =>
      api.parsersForge.rollback(targetParser, { revision }),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['parsers-forge-status'] });
      void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
      onRolledBack?.(res);
      const failedCount = res.failed_nodes?.length ?? 0;
      toast({
        title: `Rolled back ${res.parser_name} to v${res.rolled_back_to_revision}`,
        description:
          failedCount > 0
            ? `Persisted as v${res.revision}; ${failedCount} ingest node(s) pending sync.`
            : `Persisted as v${res.revision} (${res.change_reason}) and synced live.`,
        variant: failedCount > 0 ? 'destructive' : 'default',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Rollback failed', description: err.message, variant: 'destructive' });
    },
  });

  return (
    <DetailSheet
      open={parserName !== null}
      onOpenChange={(open) => {
        if (!open) {
          setExpandedRevision(null);
          onClose();
        }
      }}
      size="lg"
      breadcrumb={['etch', 'Revisions']}
      title={parserName ?? ''}
      description="Immutable PostgreSQL revision log. Rollback persists a new revision and syncs all ingest nodes."
      meta={
        revisionsQuery.data && (
          <>
            <span className="font-mono">tenant={revisionsQuery.data.tenant_id}</span>
            <span className="font-mono">
              current=
              {revisionsQuery.data.current_revision != null
                ? `v${revisionsQuery.data.current_revision}`
                : 'deleted'}
            </span>
            {revisionsQuery.data.status && (
              <span className="font-mono">status={revisionsQuery.data.status}</span>
            )}
            {matchingLogSource && (
              <Link
                to={`/ingestion/log-sources/${encodeURIComponent(matchingLogSource.id)}?tab=forge`}
                onClick={onClose}
                className="inline-flex items-center gap-1 font-sans text-primary hover:underline"
                data-testid="forge-revisions-open-source"
              >
                Open {matchingLogSource.name}
                <ExternalLink className="w-3 h-3" strokeWidth={1.5} />
              </Link>
            )}
          </>
        )
      }
      data-testid="forge-revisions-sheet"
    >
      {revisionsQuery.isLoading && (
        <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground py-4">
          <LoadingIcon variant="parse" className="w-3.5 h-3.5" />
          Loading immutable revisions…
        </div>
      )}
      {revisionsQuery.error && (
        <div
          role="alert"
          className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[11.5px] text-destructive"
        >
          {(revisionsQuery.error as Error).message || 'Failed to load parser revisions.'}
        </div>
      )}
      {revisionsQuery.data && revisionsQuery.data.revisions.length === 0 && (
        <div className="text-[11.5px] text-muted-foreground py-4">
          No persisted revisions recorded in Postgres for this parser yet.
        </div>
      )}
      {revisionsQuery.data && revisionsQuery.data.revisions.length > 0 && (
        <div className="divide-y divide-border/60">
          {revisionsQuery.data.revisions.map((rev) => {
            const isCurrent = revisionsQuery.data.current_revision === rev.revision;
            const isExpanded = expandedRevision === rev.revision;
            return (
              <div
                key={rev.revision}
                className="py-3 space-y-2 first:pt-0"
                data-testid={`forge-revision-row-v${rev.revision}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                    <span className="font-mono font-semibold text-foreground">v{rev.revision}</span>
                    {isCurrent && <StatusText tone="success">Current</StatusText>}
                    <span className="text-foreground">{rev.change_reason}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 px-2 text-[11.5px]"
                      onClick={() => setExpandedRevision(isExpanded ? null : rev.revision)}
                    >
                      {isExpanded ? 'Hide YAML' : 'View YAML'}
                    </Button>
                    {onLoadDraft && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-7 px-2 text-[11.5px]"
                        onClick={() => onLoadDraft(rev)}
                      >
                        Load Draft
                      </Button>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      className="h-7 px-2 text-[11.5px]"
                      disabled={!canEdit || isCurrent || rollbackMutation.isPending}
                      title={
                        !canEdit
                          ? 'Requires parsers:edit permission'
                          : isCurrent
                            ? 'Already active revision'
                            : `Roll back to v${rev.revision}`
                      }
                      onClick={() => {
                        if (!parserName) return;
                        rollbackMutation.mutate({ targetParser: parserName, revision: rev.revision });
                      }}
                    >
                      <RotateCcw className="w-3 h-3 mr-1" strokeWidth={1.5} />
                      Rollback
                    </Button>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-muted-foreground">
                  <span className="font-mono">created {formatIsoTimestamp(rev.created_at)}</span>
                  {rev.created_by && <span>by {rev.created_by}</span>}
                </div>
                {isExpanded && (
                  <CodeBlock
                    language="yaml"
                    code={rev.yaml_body}
                    copyable
                    copyLabel={`Copy v${rev.revision} YAML`}
                    maxHeightClassName="max-h-64"
                    className="pt-1"
                    data-testid={`forge-revision-yaml-v${rev.revision}`}
                  />
                )}
              </div>
            );
          })}
        </div>
      )}
    </DetailSheet>
  );
}

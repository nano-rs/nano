// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import * as Diff from 'diff';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Check, X, Minus, Plus, ArrowUpCircle, Rocket } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api } from '@/lib/api';
import { toastDeployResult } from '@/lib/deploy-delivery';
import { useToast } from '@/hooks/use-toast';
import { usePublishLogSource } from '@/hooks/use-api';
import { VrlLine } from '@/components/editor/VrlHighlight';
import { useVrlHighlight } from '@/components/editor/use-vrl-highlight';
import { PermissionAction } from './PermissionAction';
import {
  repositoryQueryEnabled,
  type ActionAccess,
} from './repository-action-policy';

interface ParserUpstreamDiffModalProps {
  logSourceId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  diffAccess: ActionAccess;
  dismissAccess: ActionAccess;
  applyAccess: ActionAccess;
  deployAccess: ActionAccess;
}

interface DiffLine {
  type: 'added' | 'removed' | 'unchanged';
  content: string;
  lineNumber?: number;
}

function DiffViewer({ oldText, newText }: { oldText: string; newText: string }) {
  const diffLines = useMemo(() => {
    const changes = Diff.diffLines(oldText, newText);
    const lines: DiffLine[] = [];

    let oldLineNum = 1;
    let newLineNum = 1;

    for (const change of changes) {
      const changeLines = change.value.split('\n');
      if (changeLines[changeLines.length - 1] === '') {
        changeLines.pop();
      }

      for (const line of changeLines) {
        if (change.added) {
          lines.push({ type: 'added', content: line, lineNumber: newLineNum++ });
        } else if (change.removed) {
          lines.push({ type: 'removed', content: line, lineNumber: oldLineNum++ });
        } else {
          lines.push({ type: 'unchanged', content: line, lineNumber: newLineNum });
          oldLineNum++;
          newLineNum++;
        }
      }
    }

    return lines;
  }, [oldText, newText]);

  const oldHl = useVrlHighlight(oldText);
  const newHl = useVrlHighlight(newText);

  const stats = useMemo(() => {
    const added = diffLines.filter(l => l.type === 'added').length;
    const removed = diffLines.filter(l => l.type === 'removed').length;
    return { added, removed };
  }, [diffLines]);

  if (oldText === newText) {
    return (
      <div className="p-4 text-center text-muted-foreground bg-muted/30 rounded-md">
        <Check className="w-5 h-5 mx-auto mb-2 text-green-500" />
        No differences - VRL parsers are identical
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-md border">
      <div className="flex items-center gap-4 px-3 py-2 bg-muted/50 border-b text-xs">
        <span className="text-muted-foreground">Changes:</span>
        <span className="flex items-center gap-1 text-green-600 dark:text-green-400">
          <Plus className="w-3 h-3" />
          {stats.added} added
        </span>
        <span className="flex items-center gap-1 text-red-600 dark:text-red-400">
          <Minus className="w-3 h-3" />
          {stats.removed} removed
        </span>
      </div>

      <div className="font-mono text-[11.5px]">
        {diffLines.map((line, idx) => (
          <div
            key={idx}
            className={`flex ${
              line.type === 'added'
                ? 'bg-green-500/15 text-foreground'
                : line.type === 'removed'
                ? 'bg-red-500/15 text-foreground'
                : 'text-foreground'
            }`}
          >
            <div className={`w-6 flex-shrink-0 text-center select-none ${
              line.type === 'added'
                ? 'bg-green-500/25 text-green-600'
                : line.type === 'removed'
                ? 'bg-red-500/25 text-red-600'
                : 'bg-muted/50 text-muted-foreground'
            }`}>
              {line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}
            </div>
            <pre className="flex-1 px-2 py-0.5 whitespace-pre-wrap break-all">
              <VrlLine
                segments={(line.type === 'removed' ? oldHl : newHl)[(line.lineNumber ?? 0) - 1]}
                text={line.content || ' '}
              />
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}

export function ParserUpstreamDiffModal({
  logSourceId,
  open,
  onOpenChange,
  diffAccess,
  dismissAccess,
  applyAccess,
  deployAccess,
}: ParserUpstreamDiffModalProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { mutate: publishLogSource, loading: publishing } = usePublishLogSource();
  const [appliedNeedsDeploy, setAppliedNeedsDeploy] = useState(false);

  const { data: diff, isLoading } = useQuery({
    queryKey: ['parser-upstream-diff', logSourceId],
    queryFn: () => api.parserRepositories.getUpstreamDiff(logSourceId),
    enabled: repositoryQueryEnabled(diffAccess, open),
  });

  const dismissMutation = useMutation({
    mutationFn: () => api.parserRepositories.dismissUpstreamChanges(logSourceId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates'] });
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-diff', logSourceId] });
      toast({
        title: 'Changes dismissed',
        description: 'The upstream changes have been acknowledged.',
      });
      onOpenChange(false);
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to dismiss', description: err.message, variant: 'destructive' });
    },
  });

  const applyMutation = useMutation({
    mutationFn: () => api.parserRepositories.applyUpstreamUpdate(logSourceId),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates'] });
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-diff', logSourceId] });
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      queryClient.invalidateQueries({ queryKey: ['log-source-draft-status', logSourceId] });
      if (result.needs_deploy) {
        setAppliedNeedsDeploy(true);
      } else {
        toast({ title: 'Update applied', description: result.message });
        onOpenChange(false);
      }
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to apply update', description: err.message, variant: 'destructive' });
    },
  });

  const handlePublishNow = async () => {
    try {
      // Publish (not deploy): publish creates a new active version from the
      // updated working copy and deploys it. Plain deploy re-pushes the prior
      // active version and leaves the upstream update stuck as an unpublished draft.
      const result = await publishLogSource({ id: logSourceId });
      // POST /api/log-sources/{id}/publish returns HTTP 200 with success=false
      // on VRL/deploy validation failure; never toast success or close on failure.
      if (!result?.success) {
        throw new Error(result?.message || 'Failed to publish parser update');
      }
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      queryClient.invalidateQueries({ queryKey: ['log-source-deployments', logSourceId] });
      queryClient.invalidateQueries({ queryKey: ['log-source-draft-status', logSourceId] });
      queryClient.invalidateQueries({ queryKey: ['log-source-versions', logSourceId] });
      queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers'] });
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates'] });
      toastDeployResult(toast, (generation) => api.getDeliveryStatus(generation), result, {
        title: 'Published & deployed',
        description: 'Upstream parser update published and deployed to the ingest pipeline.',
      });
      setAppliedNeedsDeploy(false);
      onOpenChange(false);
    } catch (err) {
      toast({
        title: 'Publish failed',
        description: err instanceof Error ? err.message : 'Failed to publish parser update',
        variant: 'destructive',
      });
    }
  };

  const handleClose = (value: boolean) => {
    if (!value) setAppliedNeedsDeploy(false);
    onOpenChange(value);
  };

  const vrlMatch = diff ? diff.current_vrl === diff.upstream_vrl : true;
  const hasApplicableChanges = diff ? (!vrlMatch || Boolean(diff.has_changes)) : false;

  const btn = 'h-7 text-[11.5px]';
  const footer = !diffAccess.allowed ? (
    <Button size="sm" variant="outline" className={btn} onClick={() => handleClose(false)}>
      Close
    </Button>
  ) : appliedNeedsDeploy ? (
    <>
      <Button
        size="sm"
        variant="outline"
        className={btn}
        onClick={() => {
          navigate(`/ingestion/log-sources/${logSourceId}`);
          handleClose(false);
        }}
      >
        Go to Source
      </Button>
      <PermissionAction access={deployAccess}>
        <Button
          size="sm"
          className={btn}
          onClick={handlePublishNow}
          disabled={publishing || !deployAccess.allowed}
        >
          {publishing ? (
            <LoadingIcon className="h-3.5 w-3.5" />
          ) : (
            <Rocket className="h-3.5 w-3.5" />
          )}
          Publish Now
        </Button>
      </PermissionAction>
    </>
  ) : (
    <>
      <Button size="sm" variant="outline" className={btn} onClick={() => handleClose(false)}>
        Close
      </Button>
      <PermissionAction access={dismissAccess}>
        <Button
          size="sm"
          variant="ghost"
          className={btn}
          onClick={() => dismissMutation.mutate()}
          disabled={
            dismissMutation.isPending ||
            applyMutation.isPending ||
            !dismissAccess.allowed
          }
        >
          {dismissMutation.isPending ? (
            <LoadingIcon className="h-3.5 w-3.5" />
          ) : (
            <X className="h-3.5 w-3.5" />
          )}
          Dismiss
        </Button>
      </PermissionAction>
      <PermissionAction access={applyAccess}>
        <Button
          size="sm"
          className={btn}
          onClick={() => applyMutation.mutate()}
          disabled={
            applyMutation.isPending ||
            dismissMutation.isPending ||
            !hasApplicableChanges ||
            !applyAccess.allowed
          }
        >
          {applyMutation.isPending ? (
            <LoadingIcon className="h-3.5 w-3.5" />
          ) : (
            <ArrowUpCircle className="h-3.5 w-3.5" />
          )}
          Apply Update
        </Button>
      </PermissionAction>
    </>
  );

  return (
    <DetailSheet
      open={open}
      onOpenChange={handleClose}
      size="xl"
      breadcrumb={['Parsers', 'Upstream']}
      title="Upstream Parser Changes"
      meta={
        diff ? (
          <>
            {diff.file_path && <span className="truncate">{diff.file_path}</span>}
            {diff.upstream_version && <span>v{diff.upstream_version}</span>}
          </>
        ) : undefined
      }
      footer={footer}
    >
      {!diffAccess.allowed ? (
        <div className="py-8 text-center text-[12px] text-muted-foreground">
          {diffAccess.reason}
        </div>
      ) : appliedNeedsDeploy ? (
        <div className="flex items-start gap-3 rounded-md border border-amber-500/30 bg-amber-500/10 p-3">
          <Rocket className="mt-0.5 h-4 w-4 flex-shrink-0 text-amber-500" />
          <div className="text-[12px]">
            <p className="font-medium text-amber-700 dark:text-amber-400">Parser draft updated. Publish to apply the changes.</p>
            <p className="mt-1 text-amber-600/90 dark:text-amber-400/80">
              Saved as a draft. The ingest pipeline still runs the previous version until you publish.
            </p>
          </div>
        </div>
      ) : isLoading ? (
        <div className="flex items-center justify-center py-12">
          <LoadingIcon className="h-6 w-6 text-muted-foreground" />
        </div>
      ) : diff ? (
        <div className="space-y-3">
          {/* Summary */}
          <div className="flex flex-wrap items-center gap-3 text-[12px]">
            {vrlMatch ? (
              diff.has_changes ? (
                <Badge variant="outline" className="border-amber-600 text-amber-700 dark:text-amber-400">
                  Metadata / routing changed (VRL unchanged)
                </Badge>
              ) : (
                <Badge variant="outline" className="border-green-600 text-green-700 dark:text-green-400">
                  <Check className="mr-1 h-3 w-3" />
                  VRL matches
                </Badge>
              )
            ) : (
              <Badge variant="outline" className="border-amber-600 text-amber-700 dark:text-amber-400">
                VRL changed
              </Badge>
            )}
            {diff.upstream_display_name && (
              <span className="text-muted-foreground">
                {diff.upstream_display_name}
              </span>
            )}
          </div>

          {/* Diff view */}
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <h4 className="text-[12px] font-medium">VRL Changes</h4>
              <span className="text-[11px] text-muted-foreground">
                (Your version → Upstream version)
              </span>
            </div>
            <DiffViewer
              oldText={diff.current_vrl}
              newText={diff.upstream_vrl}
            />
          </div>
        </div>
      ) : (
        <div className="py-8 text-center text-muted-foreground">
          Failed to load diff
        </div>
      )}
    </DetailSheet>
  );
}

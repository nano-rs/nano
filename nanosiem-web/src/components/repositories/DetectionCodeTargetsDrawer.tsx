// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-1745 / NAN-6165: Detection-as-Code push targets drawer in calibrated v2.7.4 styling.
// Push targets are customer-owned GitHub repos where AI-tuned rules open PRs for review.

import { Term } from '@/components/ui/term';
import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CircleAlert,
  CircleCheck,
  Eye,
  EyeOff,
  ExternalLink,
  GitPullRequest,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';
import { api } from '@/lib/api';
import type {
  DetectionCodeTarget,
  TestConnectionResult,
} from '@/lib/api/detection-code-targets';
import { useToast } from '@/hooks/use-toast';
import { Switch } from '@/components/ui/switch';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { SideDrawer, Field } from './RepoDrawers';

const DEFAULT_BASE_BRANCH = 'main';
const DEFAULT_PATH_TEMPLATE = 'detections/{rule_name}.yaml';

const INPUT_CLS =
  'h-8 w-full rounded-md border border-input-border bg-background px-3 text-[13px] text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none focus:ring-2 focus:ring-ring';
const MONO_INPUT_CLS = cn(INPUT_CLS, 'font-mono text-[12.5px]');

interface Props {
  open: boolean;
  onClose: () => void;
  /** Write access (detection_code_targets:manage). When false the surface is read-only. */
  canManage: boolean;
}

export function DetectionCodeTargetsDrawer({ open, onClose, canManage }: Props) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ['detection-code-targets'],
    queryFn: () => api.detectionCodeTargets.listTargets(),
    enabled: open,
  });
  const targets = useMemo(() => data?.targets ?? [], [data]);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [baseBranch, setBaseBranch] = useState(DEFAULT_BASE_BRANCH);
  const [pathTemplate, setPathTemplate] = useState(DEFAULT_PATH_TEMPLATE);
  const [enabled, setEnabled] = useState(true);
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);

  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Map<string, TestConnectionResult>>(new Map());
  const [testingId, setTestingId] = useState<string | null>(null);

  const editingTarget = targets.find((t) => t.id === editingId) ?? null;

  const resetForm = () => {
    setEditingId(null);
    setName('');
    setRepoUrl('');
    setBaseBranch(DEFAULT_BASE_BRANCH);
    setPathTemplate(DEFAULT_PATH_TEMPLATE);
    setEnabled(true);
    setToken('');
    setShowToken(false);
  };

  useEffect(() => {
    if (open) resetForm();
  }, [open]);

  const loadForEdit = (t: DetectionCodeTarget) => {
    setEditingId(t.id);
    setName(t.name);
    setRepoUrl(t.repo_url);
    setBaseBranch(t.base_branch || DEFAULT_BASE_BRANCH);
    setPathTemplate(t.path_template || DEFAULT_PATH_TEMPLATE);
    setEnabled(t.enabled);
    setToken('');
    setShowToken(false);
  };

  const saveMutation = useMutation({
    mutationFn: async (): Promise<DetectionCodeTarget> => {
      const trimmedToken = token.trim();
      if (editingId) {
        const updated = await api.detectionCodeTargets.updateTarget(editingId, {
          name: name.trim(),
          repo_url: repoUrl.trim(),
          base_branch: baseBranch.trim() || DEFAULT_BASE_BRANCH,
          path_template: pathTemplate.trim() || DEFAULT_PATH_TEMPLATE,
          enabled,
        });
        if (trimmedToken) {
          return api.detectionCodeTargets.setToken(editingId, trimmedToken);
        }
        return updated;
      }
      return api.detectionCodeTargets.createTarget({
        name: name.trim(),
        repo_url: repoUrl.trim(),
        base_branch: baseBranch.trim() || DEFAULT_BASE_BRANCH,
        path_template: pathTemplate.trim() || DEFAULT_PATH_TEMPLATE,
        enabled,
        token: trimmedToken || undefined,
      });
    },
    onSuccess: () => {
      const wasEditing = editingId !== null;
      queryClient.invalidateQueries({ queryKey: ['detection-code-targets'] });
      toast({ title: wasEditing ? 'Push target updated' : 'Push target added' });
      resetForm();
    },
    onError: (err: Error) => {
      toast({ title: 'Save failed', description: err.message, variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.detectionCodeTargets.deleteTarget(id),
    onSuccess: (_res, id) => {
      queryClient.invalidateQueries({ queryKey: ['detection-code-targets'] });
      if (editingId === id) resetForm();
      setDeleteTargetId(null);
      toast({ title: 'Push target removed' });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to remove target', description: err.message, variant: 'destructive' });
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) => api.detectionCodeTargets.testConnection(id),
    onMutate: (id: string) => {
      setTestingId(id);
    },
    onSuccess: (result, id) => {
      setTestResults((m) => new Map(m).set(id, result));
      setTestingId(null);
    },
    onError: (err: Error, id) => {
      setTestResults((m) =>
        new Map(m).set(id, {
          success: false,
          can_read: false,
          can_write: false,
          default_branch: null,
          error_code: 'request_failed',
          message: err.message,
        }),
      );
      setTestingId(null);
    },
  });

  const valid = name.trim().length > 0 && repoUrl.trim().length > 0;
  const targetPendingDelete = targets.find((t) => t.id === deleteTargetId) ?? null;

  return (
    <>
      <SideDrawer
        open={open}
        onClose={onClose}
        breadcrumb={['Rule repositories', 'Push targets']}
        title="Detection-as-Code push targets"
        subtitle="pivt-tuned rules open pull requests in your Git repository"
        width={580}
        footer={
          canManage ? (
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={resetForm}
                className="inline-flex h-8 items-center rounded-md border border-border bg-transparent px-3 text-[13px] font-medium text-foreground transition-colors hover:bg-muted"
              >
                {editingId ? 'Cancel edit' : 'Clear'}
              </button>
              <button
                type="button"
                onClick={() => saveMutation.mutate()}
                disabled={!valid || saveMutation.isPending}
                className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-[13px] font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {saveMutation.isPending ? (
                  <LoadingIcon className="h-3.5 w-3.5" strokeWidth={1.5} />
                ) : editingId ? (
                  <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                ) : (
                  <Plus className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
                {editingId ? 'Save changes' : 'Add target'}
              </button>
            </div>
          ) : undefined
        }
      >
        <div className="space-y-5 px-6 py-5">
          {/* Push-vs-pull explainer */}
          <div className="flex items-start gap-2.5 rounded-lg border border-border bg-background/60 px-3.5 py-2.5 text-[12.5px] leading-relaxed text-muted-foreground">
            <GitPullRequest className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.5} />
            <div>
              <Term id="push-target">Push targets</Term> are separate from rule sources. When nano
              proposes a rule change, it opens a pull request here for your review. After you merge,
              your own pipeline deploys the rule.
            </div>
          </div>

          {/* Existing targets */}
          <div>
            <h3 className="m-0 mb-2.5 text-[13px] font-semibold text-foreground">
              Configured targets
            </h3>
            {isLoading ? (
              <div className="flex items-center justify-center py-8 text-muted-foreground">
                <LoadingIcon className="h-4 w-4" strokeWidth={1.5} />
              </div>
            ) : targets.length === 0 ? (
              <div className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-[12.5px] text-muted-foreground">
                No push targets configured yet.
              </div>
            ) : (
              <div className="flex flex-col gap-2.5">
                {targets.map((t) => (
                  <TargetCard
                    key={t.id}
                    target={t}
                    active={t.id === editingId}
                    canManage={canManage}
                    testing={testingId === t.id}
                    testResult={testResults.get(t.id)}
                    onEdit={() => loadForEdit(t)}
                    onDelete={() => setDeleteTargetId(t.id)}
                    onTest={() => testMutation.mutate(t.id)}
                  />
                ))}
              </div>
            )}
          </div>

          {/* Create / edit form */}
          {canManage ? (
            <div className="space-y-4 border-t border-border pt-5">
              <div className="flex items-baseline gap-2">
                <h3 className="m-0 text-[13px] font-semibold text-foreground">
                  {editingId ? 'Edit target' : 'Add a push target'}
                </h3>
                {editingId && (
                  <span className="truncate font-mono text-[12px] text-muted-foreground">
                    {editingTarget?.name}
                  </span>
                )}
              </div>

              <Field label="Display name">
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="acme detections (prod)"
                  className={INPUT_CLS}
                />
              </Field>
              <Field label="Repository URL">
                <input
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/acme-corp/detections"
                  className={MONO_INPUT_CLS}
                />
              </Field>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label="Base branch">
                  <input
                    value={baseBranch}
                    onChange={(e) => setBaseBranch(e.target.value)}
                    placeholder={DEFAULT_BASE_BRANCH}
                    className={MONO_INPUT_CLS}
                  />
                </Field>
                <Field label="Path template">
                  <input
                    value={pathTemplate}
                    onChange={(e) => setPathTemplate(e.target.value)}
                    placeholder={DEFAULT_PATH_TEMPLATE}
                    className={MONO_INPUT_CLS}
                  />
                </Field>
              </div>

              <Field label="Status">
                <div className="flex h-8 items-center gap-2.5">
                  <Switch checked={enabled} onCheckedChange={setEnabled} />
                  <span className="text-[12.5px] text-muted-foreground">
                    {enabled
                      ? 'Enabled: nano may open pull requests here'
                      : 'Paused: no pull requests will be opened'}
                  </span>
                </div>
              </Field>

              <Field label="Access token (PAT)">
                <div className="relative">
                  <input
                    type={showToken ? 'text' : 'password'}
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    autoComplete="off"
                    placeholder={
                      editingTarget?.has_token
                        ? '••••••••••••••••'
                        : 'ghp_... (needs write access to open PRs)'
                    }
                    className={cn(MONO_INPUT_CLS, 'pr-9')}
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((v) => !v)}
                    className="absolute right-1 top-1/2 flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
                    aria-label={showToken ? 'Hide token' : 'Show token'}
                  >
                    {showToken ? (
                      <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                    ) : (
                      <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                    )}
                  </button>
                </div>
                {editingTarget?.has_token ? (
                  <p className="m-0 flex items-center gap-1.5 text-[12px] text-success">
                    <CircleCheck className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
                    Token saved. Enter a new token to replace it.
                  </p>
                ) : (
                  <p className="m-0 text-[12px] text-muted-foreground">
                    Stored encrypted on the server and never shown again.
                    {editingId && ' Add a token, then run Test connection above.'}
                  </p>
                )}
              </Field>
            </div>
          ) : (
            <div className="border-t border-border pt-4">
              <div className="rounded-lg border border-border bg-background/60 px-3.5 py-2.5 text-[12.5px] leading-relaxed text-muted-foreground">
                Read-only. Managing targets requires{' '}
                <span className="font-mono text-foreground">detection_code_targets:manage</span>.
              </div>
            </div>
          )}
        </div>
      </SideDrawer>

      <ConfirmDialog
        open={!!deleteTargetId}
        onOpenChange={(o) => !o && setDeleteTargetId(null)}
        variant="danger"
        title="Remove push target"
        description={
          <>
            nano will stop opening pull requests in{' '}
            <span className="font-medium text-foreground">{targetPendingDelete?.name}</span>. The
            stored token is deleted. This does not touch any pull requests already open in the repo.
          </>
        }
        confirmLabel="Remove"
        loading={deleteMutation.isPending}
        onConfirm={() => deleteTargetId && deleteMutation.mutate(deleteTargetId)}
      />
    </>
  );
}

// ------------------------------------------------------------------
// Target card
// ------------------------------------------------------------------

function TargetCard({
  target,
  active,
  canManage,
  testing,
  testResult,
  onEdit,
  onDelete,
  onTest,
}: {
  target: DetectionCodeTarget;
  active: boolean;
  canManage: boolean;
  testing: boolean;
  testResult?: TestConnectionResult;
  onEdit: () => void;
  onDelete: () => void;
  onTest: () => void;
}) {
  return (
    <div
      className={cn(
        'rounded-lg border bg-background/60',
        active ? 'border-primary/50' : 'border-border',
      )}
    >
      <div className="px-3.5 py-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="truncate text-[13px] font-medium text-foreground">{target.name}</span>
          <span
            className={cn(
              'inline-flex items-center gap-1.5 text-[12px]',
              target.enabled ? 'text-success' : 'text-muted-foreground',
            )}
          >
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                target.enabled ? 'bg-success' : 'bg-muted-foreground',
              )}
            />
            {target.enabled ? 'Enabled' : 'Paused'}
          </span>
          <span
            className={cn(
              'text-[12px]',
              target.has_token ? 'text-muted-foreground' : 'text-warning',
            )}
          >
            {target.has_token ? 'Token set' : 'No token'}
          </span>
        </div>

        <div className="mt-1 truncate font-mono text-[12px] text-muted-foreground">
          {target.repo_url}
        </div>

        <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] text-muted-foreground">
          <span>branch {target.base_branch}</span>
          <span className="truncate">path {target.path_template}</span>
          {target.last_pr_url && (
            <a
              href={target.last_pr_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-sans text-[12px] text-primary hover:underline"
            >
              <GitPullRequest className="h-3 w-3" strokeWidth={1.5} />
              Last PR
              <ExternalLink className="h-3 w-3" strokeWidth={1.5} />
            </a>
          )}
        </div>
      </div>

      {testResult && (
        <div
          className={cn(
            'mx-3.5 mb-3 flex items-start gap-2 rounded-md border px-3 py-2 text-[12px]',
            testResult.success
              ? 'border-success/30 bg-success/10 text-success'
              : 'border-warning/30 bg-warning/10 text-warning',
          )}
        >
          {testResult.success ? (
            <CircleCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
          ) : (
            <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
          )}
          <div className="min-w-0">
            <div className="leading-snug">{testResult.message}</div>
            <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-[11px] opacity-85">
              <span>read {testResult.can_read ? 'ok' : 'no'}</span>
              <span>write {testResult.can_write ? 'ok' : 'no'}</span>
              {testResult.default_branch && <span>default {testResult.default_branch}</span>}
            </div>
          </div>
        </div>
      )}

      {canManage && (
        <div className="flex items-center gap-2 border-t border-border px-3.5 py-2">
          <button
            type="button"
            onClick={onTest}
            disabled={testing || !target.has_token}
            title={target.has_token ? undefined : 'Add a token first to test the connection'}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[12px] text-foreground transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
          >
            {testing ? (
              <LoadingIcon className="h-3 w-3" strokeWidth={1.5} />
            ) : (
              <RefreshCw className="h-3 w-3" strokeWidth={1.5} />
            )}
            Test connection
          </button>
          <div className="flex-1" />
          <button
            type="button"
            onClick={onEdit}
            className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-[12px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Pencil className="h-3 w-3" strokeWidth={1.5} />
            Edit
          </button>
          <button
            type="button"
            onClick={onDelete}
            className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-[12px] text-muted-foreground transition-colors hover:bg-destructive/10 hover:text-destructive"
          >
            <Trash2 className="h-3 w-3" strokeWidth={1.5} />
            Remove
          </button>
        </div>
      )}
    </div>
  );
}

export default DetectionCodeTargetsDrawer;

// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useState } from 'react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { usePivtPage } from '@/contexts/pivt-page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { Textarea } from '@/components/ui/textarea';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice } from '@/components/ui/notice';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import {
  ChevronLeft,
  ChevronRight,
  Play,
  Send,
  AlertTriangle,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { useGdprRequests } from '@/hooks/use-api';
import { api } from '@/lib/api';
import type {
  GdprIdentifierType,
  GdprAnonymizationStatus,
  GdprAnonymizationPreview,
} from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import { Term } from '@/components/ui/term';

const IDENTIFIER_TYPES: { value: GdprIdentifierType; label: string }[] = [
  { value: 'username', label: 'Username' },
  { value: 'email', label: 'Email' },
  { value: 'ip', label: 'IP address' },
];

const STATUS: Record<GdprAnonymizationStatus, { label: string; tone: StatusTone }> = {
  pending: { label: 'Pending', tone: 'warning' },
  running: { label: 'Running', tone: 'info' },
  completed: { label: 'Completed', tone: 'success' },
  failed: { label: 'Failed', tone: 'danger' },
};

function StatusPill({ status }: { status: GdprAnonymizationStatus }) {
  return <StatusText tone={STATUS[status].tone}>{STATUS[status].label}</StatusText>;
}

export function GdprAnonymizationPage() {
  useDocumentTitle('GDPR & Compliance');
  useBreadcrumbTitle('GDPR & Compliance');
  const { toast } = useToast();
  const baseId = useId();

  // Form state
  const [identifierType, setIdentifierType] = useState<GdprIdentifierType>('username');
  const [identifierValue, setIdentifierValue] = useState('');
  const [justification, setJustification] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Preview dialog
  const [preview, setPreview] = useState<GdprAnonymizationPreview | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);

  // Execute confirmation dialog
  const [executeId, setExecuteId] = useState<string | null>(null);
  const [executeOpen, setExecuteOpen] = useState(false);
  const [executing, setExecuting] = useState(false);

  // Pagination
  const [offset, setOffset] = useState(0);
  const limit = 20;

  const { data, loading, error, refetch } = useGdprRequests(limit, offset);
  const requests = data?.requests ?? [];
  const total = data?.total ?? 0;
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const hasRunningRequest = requests.some((r) => r.status === 'running');

  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'settings',
      title: 'GDPR & Compliance',
      facts: [
        { label: 'requests', value: `${total} total${hasRunningRequest ? ' · running' : ''}` },
      ],
      data: {
        total,
        has_running_request: hasRunningRequest,
        // Privacy-safe: omit raw PII identifier_value from pivt page context.
        requests: requests.slice(0, 15).map((r) => ({
          id: r.id,
          identifier_type: r.identifier_type,
          status: r.status,
          created_at: r.created_at,
        })),
      },
    }),
    suggestions: ['How does GDPR anonymization redact logs without breaking audit integrity?'],
  });

  useEffect(() => {
    if (!hasRunningRequest) return;
    const timer = window.setInterval(() => {
      refetch();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [hasRunningRequest, refetch]);

  const id = (suffix: string) => `${baseId}-${suffix}`;

  const handleSubmit = async () => {
    if (submitting) return;
    if (!identifierValue.trim()) {
      toast({
        title: 'Identifier required',
        description: 'Enter an identifier value to anonymize.',
        variant: 'destructive',
      });
      return;
    }
    setSubmitting(true);
    try {
      const result = await api.submitGdprRequest({
        identifier_type: identifierType,
        identifier_value: identifierValue.trim(),
        justification: justification.trim() || undefined,
      });
      setPreview(result);
      setPreviewOpen(true);
    } catch (err) {
      toast({
        title: 'Submission failed',
        description: err instanceof Error ? err.message : 'Failed to submit anonymization request',
        variant: 'destructive',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const resetPreviewAndRefresh = (showCreatedToast: boolean) => {
    setPreviewOpen(false);
    setPreview(null);
    setIdentifierValue('');
    setJustification('');
    if (showCreatedToast) {
      toast({
        title: 'Request created',
        description: 'Anonymization request is pending. Click Execute when ready.',
      });
    }
    refetch();
  };

  const handlePreviewConfirm = () => {
    resetPreviewAndRefresh(true);
  };

  const handlePreviewOpenChange = (open: boolean) => {
    if (!open && previewOpen) {
      resetPreviewAndRefresh(false);
      return;
    }
    setPreviewOpen(open);
  };

  const handleExecute = async () => {
    if (!executeId || executing) return;
    setExecuting(true);
    try {
      await api.executeGdprRequest(executeId);
      toast({
        title: 'Execution started',
        description: 'Anonymization mutations have been submitted.',
      });
      refetch();
    } catch (err) {
      toast({
        title: 'Execution failed',
        description: err instanceof Error ? err.message : 'Failed to execute anonymization',
        variant: 'destructive',
      });
    } finally {
      setExecuting(false);
      setExecuteOpen(false);
      setExecuteId(null);
    }
  };

  const totalAffected = (r: typeof requests[0]) =>
    r.logs_affected +
    r.identity_observations_affected +
    r.cloud_activity_affected +
    r.user_registry_affected;

  const placeholderFor = (t: GdprIdentifierType) =>
    t === 'ip' ? '192.168.1.100' : t === 'email' ? 'user@example.com' : 'jdoe';

  return (
    <div className="w-full px-3 sm:px-6 pt-5 pb-6 space-y-7">
      <PageHeader
        title="GDPR & Compliance"
        description={
          <>
            Remove a person&apos;s details from nano when they ask (<Term id="gdpr-anonymization">anonymization</Term> requests).
          </>
        }
      />

      {/* SUBMIT REQUEST */}
      <section>
        <h2 className="mb-1 text-[12.5px] font-semibold text-foreground">Submit request</h2>
        <p className="text-[11.5px] text-muted-foreground mb-3">
          This hides the person&apos;s details from search right away, then removes them from
          storage. We keep only a scrambled fingerprint as proof.
        </p>

        <div className="flex flex-col">
          <div className="flex items-start justify-between gap-4 py-3 border-b border-border/60">
            <div className="min-w-0 flex-1">
              <label htmlFor={id('identifier-type')} className="text-[12.5px] font-medium text-foreground cursor-pointer">
                Identifier type
              </label>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                The kind of value, which decides where nano looks for it.
              </div>
            </div>
            <Select
              value={identifierType}
              onValueChange={(v) => setIdentifierType(v as GdprIdentifierType)}
            >
              <SelectTrigger
                id={id('identifier-type')}
                className="h-8 w-[180px] text-[12px] shrink-0"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {IDENTIFIER_TYPES.map((t) => (
                  <SelectItem key={t.value} value={t.value}>
                    {t.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="flex items-start justify-between gap-4 py-3 border-b border-border/60">
            <div className="min-w-0 flex-1">
              <label htmlFor={id('identifier-value')} className="text-[12.5px] font-medium text-foreground cursor-pointer">
                Identifier value
              </label>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                Enter the exact username, email, or IP address to erase.
              </div>
            </div>
            <Input
              id={id('identifier-value')}
              placeholder={placeholderFor(identifierType)}
              value={identifierValue}
              onChange={(e) => setIdentifierValue(e.target.value)}
              className="h-8 w-[280px] text-[12px] font-mono shrink-0"
            />
          </div>

          <div className="flex items-start justify-between gap-4 py-3 border-b border-border/60">
            <div className="min-w-0 flex-1">
              <label htmlFor={id('justification')} className="text-[12.5px] font-medium text-foreground cursor-pointer">
                Justification (optional)
              </label>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                Recorded on the audit trail, e.g. a ticket reference.
              </div>
            </div>
            <Textarea
              id={id('justification')}
              placeholder="GDPR erasure request ticket #..."
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              className="text-[12px] resize-none w-[280px] shrink-0"
              rows={2}
            />
          </div>

          <div className="flex justify-end pt-4">
            <Button
              onClick={handleSubmit}
              disabled={submitting}
              size="sm"
              className="h-8 text-[12px] px-2.5"
            >
              {submitting ? (
                <LoadingIcon className="w-3 h-3" />
              ) : (
                <Send className="w-3 h-3" />
              )}
              Submit request
            </Button>
          </div>
        </div>
      </section>

      {/* REQUESTS */}
      <section>
        <h2 className="mb-1 text-[12.5px] font-semibold text-foreground">Requests</h2>
        <p className="text-[11.5px] text-muted-foreground mb-3">
          Check how many rows each request will change, then run it.
        </p>

        {loading && requests.length === 0 ? (
          <div className="flex items-center justify-center py-12">
            <LoadingIcon className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : error && requests.length === 0 ? (
          <div
            data-testid="gdpr-requests-error"
            className="flex items-center justify-between gap-4 rounded-md border border-destructive/25 bg-destructive/5 px-3.5 py-3"
          >
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="w-3.5 h-3.5 text-destructive shrink-0" />
              <span className="text-[12px] text-foreground truncate">
                Failed to load anonymization requests: {error.message || 'Unknown error'}
              </span>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-[12px] px-2.5 border-border shrink-0"
              onClick={() => refetch()}
            >
              Retry
            </Button>
          </div>
        ) : (
          <div>
            {error && (
              <div
                data-testid="gdpr-requests-error"
                className="flex items-center justify-between gap-3 border-b border-destructive/25 bg-destructive/5 px-3 py-2 text-[11.5px]"
              >
                <span className="text-destructive truncate">
                  Refresh failed: {error.message || 'Unknown error'}
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  className="h-6 text-[11px] px-2 border-border shrink-0"
                  onClick={() => refetch()}
                >
                  Retry
                </Button>
              </div>
            )}
            <div className="overflow-x-auto">
              <div className="min-w-[820px]">
            <div className="grid grid-cols-[100px_120px_100px_120px_minmax(140px,1fr)_minmax(160px,auto)] gap-3 px-3 py-1.5 border-b border-border text-[11.5px] text-muted-foreground font-medium">
              <div>ID</div>
              <div>Type</div>
              <div>Status</div>
              <div>Affected rows</div>
              <div>Created</div>
              <div>Actions</div>
            </div>

            {requests.length === 0 ? (
              <div className="px-3 py-10 text-center text-[12px] text-muted-foreground">
                No anonymization requests yet.
              </div>
            ) : (
              requests.map((r) => (
                <div
                  key={r.id}
                  className="grid grid-cols-[100px_120px_100px_120px_minmax(140px,1fr)_minmax(160px,auto)] gap-3 items-center px-3 h-11 border-b border-border/60 hover:bg-card/50 transition-colors"
                >
                  <span className="font-mono text-[11px] text-muted-foreground truncate">
                    {r.id.slice(0, 8)}…
                  </span>
                  <span className="text-[12px] text-foreground capitalize">
                    {r.identifier_type}
                  </span>
                  <StatusPill status={r.status} />
                  <span className="font-mono text-[11.5px] text-foreground tabular-nums">
                    {totalAffected(r).toLocaleString()}
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground truncate">
                    {formatUTC(r.created_at)}
                  </span>
                  <div className="flex items-center gap-2 min-w-0">
                    {r.status === 'pending' && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px] px-2.5 border-border"
                        onClick={() => {
                          setExecuteId(r.id);
                          setExecuteOpen(true);
                        }}
                      >
                        <Play className="w-3 h-3" />
                        Execute
                      </Button>
                    )}
                    {r.status === 'failed' && r.error_message && (
                      <span
                        className="font-mono text-[11px] text-destructive truncate"
                        title={r.error_message}
                      >
                        {r.error_message}
                      </span>
                    )}
                    {/* A finished request can still have left something alone. */}
                    {r.status === 'completed' && r.error_message && (
                      <span
                        className="font-mono text-[11px] text-warning truncate"
                        title={r.error_message}
                      >
                        {r.error_message}
                      </span>
                    )}
                  </div>
                </div>
              ))
            )}
              </div>
            </div>
          </div>
        )}

        {/* Pagination + count */}
        {(total > 0 || requests.length > 0) && (
          <div className="flex items-center justify-between pt-3">
            <span className="font-mono text-[11px] text-muted-foreground">
              {total === 0
                ? '0 requests'
                : `${offset + 1}–${Math.min(offset + limit, total)} of ${total}`}
            </span>
            {total > limit && (
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                  disabled={offset === 0}
                  className="h-7 w-7 p-0 border-border"
                  aria-label="Previous page"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </Button>
                <span className="font-mono text-[11px] text-muted-foreground">
                  Page {currentPage} of {totalPages}
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setOffset(offset + limit)}
                  disabled={offset + limit >= total}
                  className="h-7 w-7 p-0 border-border"
                  aria-label="Next page"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </Button>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Preview dialog (after submit) */}
      <ConfirmDialog
        open={previewOpen}
        onOpenChange={handlePreviewOpenChange}
        title="Anonymization request created"
        description="The request is pending. Estimated affected rows by source:"
        cancelLabel="Close"
        onCancel={() => resetPreviewAndRefresh(false)}
        confirmLabel="OK"
        onConfirm={handlePreviewConfirm}
      >
          {preview && (
            <div>
              <div className="flex flex-col">
                {[
                  { label: 'Logs (non-cloud)', value: preview.estimated_logs },
                  { label: 'Identity observations', value: preview.estimated_identity_observations },
                  { label: 'Cloud activity (OCSF 6003)', value: preview.estimated_cloud_activity },
                  { label: 'User registry', value: preview.estimated_user_registry },
                ].map(({ label, value }) => (
                  <div
                    key={label}
                    className="grid grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[180px_1fr] items-center gap-4 py-2 border-b border-border/60 last:border-b-0"
                  >
                    <span className="text-[11.5px] text-muted-foreground">{label}</span>
                    <span className="font-mono text-[12px] text-foreground tabular-nums">
                      {value.toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
              {preview.limitations.length > 0 && (
                <Notice
                  tone="warning"
                  className="mt-3"
                  title="Limitations"
                  icon={<AlertTriangle className="h-3.5 w-3.5" strokeWidth={1.5} />}
                >
                  <ul className="list-disc pl-4 text-[11.5px] text-muted-foreground space-y-0.5 leading-relaxed">
                    {preview.limitations.map((l, i) => (
                      <li key={i}>{l}</li>
                    ))}
                  </ul>
                </Notice>
              )}
            </div>
          )}
      </ConfirmDialog>

      {/* Execute confirmation dialog */}
      <ConfirmDialog
        open={executeOpen}
        onOpenChange={setExecuteOpen}
        variant="danger"
        title="Execute anonymization"
        description="This cannot be undone. It permanently anonymizes all matching PII across logs, identity observations, cloud activity, and the user registry. The original values cannot be recovered."
        confirmLabel="Execute"
        loading={executing}
        onConfirm={handleExecute}
      />
    </div>
  );
}

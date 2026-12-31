// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Ingestion → Ingest tokens (NAN-4907, ported from main's NAN-3770 / NAN-3806
 * panel): named, revocable per-source HEC / HTTP / OTLP ingest tokens plus the
 * install token (`VECTOR_AUTH_TOKEN`, "Install token (legacy)").
 *
 * A token decides the source. Every token is bound to one log source when it
 * is issued, and every event sent with it lands in that source whatever
 * sourcetype it declares. A token whose source was deleted is refused until an
 * admin binds it here. A binding never changes: rotate keeps it, revoke and
 * issue a new token to move a sender.
 *
 * The install token on an upgraded deployment starts in the deprecated legacy
 * multiplex mode (routed by the sender's X-Source-Type, as before). The panel
 * flags it and offers "Bind to a source" or "Stop multiplexing".
 *
 * A token value is shown once, in the issue dialog, and is never readable
 * again (the server keeps only its SHA-256). Rows carry the prefix only.
 * Vector re-reads its hashed tokens file every ~2 s, so issue, bind and revoke
 * take effect within seconds.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Code2,
  Copy,
  KeyRound,
  Link2,
  Plus,
  RotateCcw,
  Search,
  ShieldOff,
} from 'lucide-react';

import { Snippet } from '@/components/add-data/CopySnippet';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { FilterTabs, type FilterTabOption } from '@/components/ui/filter-tabs';
import { Notice } from '@/components/ui/notice';
import { StatusText } from '@/components/ui/status-text';
import { useAuth } from '@/contexts/AuthContext';
import { toast as showToast, useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import {
  INGEST_TOKENS_QUERY_KEY,
  type BindableSource,
  type CreateIngestTokenOptions,
  type IngestMode,
  type IngestToken,
  type IssuedIngestToken,
} from '@/lib/api/ingest-tokens';
import type { IngestEndpoint } from '@/lib/api/types';
import {
  directOcsfCurl,
  hecCurl,
  httpCurl,
  resolveSnippetEndpoints,
  tokenEnvVar,
  vectorAggregator,
} from '@/lib/ingest-token-snippets';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';
import { InputGroup } from '@/components/ui/input-group';
import { copyText } from '@/lib/clipboard';

function shortTime(iso?: string | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 16).replace('T', ' ');
}

/** The token is shown only once, so a failed copy must be said out loud. */
async function copyToken(token: string, setCopied: (copied: boolean) => void): Promise<void> {
  const ok = await copyText(token);
  setCopied(ok);
  if (!ok) {
    showToast({
      title: 'Copy failed',
      description: 'Select the text and copy it by hand before you close this.',
      variant: 'destructive',
    });
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : 'Request failed';
}

function TokenState({ state }: { state: string }) {
  const tone =
    state === 'active' || state === 'enabled'
      ? 'success'
      : state === 'public refused'
        ? 'danger'
        : state === 'disabled' || state === 'unbound' || state === 'legacy multiplex'
          ? 'warning'
          : 'neutral';
  return <StatusText tone={tone}>{state}</StatusText>;
}

function IngestModeBadge({ mode }: { mode?: IngestMode }) {
  if (mode !== 'direct_ocsf') return null;
  return (
    <span
      data-testid="ingest-mode-badge"
      className="whitespace-nowrap text-[11px] text-primary"
      title="Direct OCSF token: accepts pre-normalized OCSF events on POST /v1/direct-ocsf"
    >
      direct ocsf
    </span>
  );
}

/** Source column: route key in mono, source name muted only when it adds distinct information. */
function SourceCell({
  name,
  routeKey,
  tokenName,
}: {
  name?: string | null;
  routeKey?: string | null;
  tokenName?: string | null;
}) {
  if (!routeKey) return <span className="text-[11px] text-warning">no source</span>;
  const norm = (s: string) => s.trim().toLowerCase().replace(/[\s_-]+/g, '');
  const rkNorm = norm(routeKey);
  const nameNorm = name ? norm(name) : '';
  const tokenNorm = tokenName ? norm(tokenName) : '';
  const showName = Boolean(name && nameNorm !== rkNorm && nameNorm !== tokenNorm);
  return (
    <span className="inline-flex items-baseline gap-1.5 min-w-0">
      <span className="font-mono text-[11.5px] text-foreground truncate">{routeKey}</span>
      {showName && <span className="truncate text-[11px] text-muted-foreground">{name}</span>}
    </span>
  );
}

/** The shared Select over bindable sources. */
function SourcePicker({
  id,
  label,
  sources,
  value,
  onChange,
  disabled,
}: {
  id: string;
  label: string;
  sources: BindableSource[];
  value: string;
  onChange: (sourceId: string) => void;
  disabled?: boolean;
}) {
  return (
    <Select value={value} onValueChange={onChange} disabled={disabled || sources.length === 0}>
      <SelectTrigger id={id} aria-label={label} className="h-8 px-2.5 text-[12px]">
        <SelectValue placeholder={sources.length ? 'Pick a source…' : 'No source can receive pushed events yet'} />
      </SelectTrigger>
      <SelectContent>
        {sources.map((source) => (
          <SelectItem key={source.source_id} value={source.source_id}>
            <span className="font-mono text-[11px]">{source.route_key}</span>
            <span className="ml-2 text-muted-foreground">{source.name}</span>
            {!source.enabled && <span className="ml-2 text-[11px] text-warning">disabled</span>}
            {source.deployed === false && (
              <span className="ml-2 text-[11px] text-muted-foreground">no parser yet</span>
            )}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

/** The issue sheet: name + source (+ ingest mode) → value shown once, with copy. */
function IssueTokenDialog({
  open,
  onOpenChange,
  sources,
  initialSourceId,
  endpoint,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sources: BindableSource[];
  initialSourceId?: string;
  endpoint?: IngestEndpoint | null;
}) {
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [sourceId, setSourceId] = useState(initialSourceId ?? '');
  const [ingestMode, setIngestMode] = useState<IngestMode>('standard');
  const [skipEnrichment, setSkipEnrichment] = useState(true);
  const [skipPipelines, setSkipPipelines] = useState(true);
  const [issued, setIssued] = useState<IssuedIngestToken | null>(null);
  const [copied, setCopied] = useState(false);
  // NAN-5867: the title holds a glossary Term, which is focusable. Open on the
  // name field, and move to Copy once the token is issued, so the first focus
  // never lands on (and opens) the title's definition.
  const nameRef = useRef<HTMLInputElement>(null);
  const copyRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (issued) copyRef.current?.focus();
  }, [issued]);
  const create = useMutation({
    mutationFn: ({
      value,
      source,
      options,
    }: {
      value: string;
      source: string;
      options?: CreateIngestTokenOptions;
    }) => (options ? api.ingestTokens.create(value, source, options) : api.ingestTokens.create(value, source)),
    onSuccess: (result) => {
      setIssued(result);
      void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY });
    },
  });

  const close = (next: boolean) => {
    if (!next) {
      if (create.isPending) return;
      // Drop the value from memory as soon as the dialog closes.
      setIssued(null);
      setName('');
      setSourceId('');
      setIngestMode('standard');
      setSkipEnrichment(true);
      setSkipPipelines(true);
      setCopied(false);
      create.reset();
    }
    onOpenChange(next);
  };

  const copy = async () => {
    if (!issued) return;
    await copyToken(issued.token, setCopied);
  };

  const canIssue = !!name.trim() && !!sourceId && !create.isPending;
  const submit = () => {
    if (!canIssue) return;
    const options: CreateIngestTokenOptions | undefined =
      ingestMode === 'direct_ocsf'
        ? {
            ingest_mode: 'direct_ocsf',
            skip_enrichment: skipEnrichment,
            skip_pipelines: skipPipelines,
          }
        : undefined;
    create.mutate({ value: name.trim(), source: sourceId, options });
  };
  const endpoints = resolveSnippetEndpoints(endpoint);

  return (
    <DetailSheet
      open={open}
      onOpenChange={close}
      dismissOnOutsideClick={!create.isPending}
      size="md"
      icon={<KeyRound className="w-4 h-4" strokeWidth={1.5} />}
      title={<>New <Term id="ingest-credential">ingest token</Term></>}
      description={
        issued
          ? issued.ingest_ready?.ready
            ? 'Copy the token now. It is shown once and cannot be read again. Ingest already accepts it.'
            : `Copy the token now. It is shown once and cannot be read again. HEC/HTTP may answer 401 for about ${issued.ingest_ready?.retry_after_secs ?? issued.active_within_secs ?? 10} s; retry.`
          : 'Name the sender and pick its source. Its events land there whatever sourcetype they declare; the binding never changes.'
      }
      data-testid="issue-ingest-token-dialog"
      onOpenAutoFocus={(e) => {
        e.preventDefault();
        (issued ? copyRef.current : nameRef.current)?.focus();
      }}
      footer={
        issued ? (
          <Button size="sm" className="h-8 text-[12px]" onClick={() => close(false)}>
            Done
          </Button>
        ) : (
          <>
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-[12px]"
              disabled={create.isPending}
              onClick={() => close(false)}
            >
              Cancel
            </Button>
            <Button size="sm" className="h-8 text-[12px]" disabled={!canIssue} onClick={submit}>
              {create.isPending ? 'Issuing…' : 'Issue token'}
            </Button>
          </>
        )
      }
    >
      <div className="space-y-2">
        {issued ? (
          <>
            <div className="flex items-center flex-wrap gap-2 text-[11px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span className="font-mono text-foreground">{issued.credential.name}</span>
                <span aria-hidden="true">→</span>
                <span className="font-mono text-foreground">{issued.credential.route_key}</span>
              </span>
              <IngestModeBadge mode={issued.credential.ingest_mode} />
              <span className="font-mono">{issued.credential.credential_id}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <code
                className="flex-1 min-w-0 break-all rounded-sm border border-border bg-muted/40 px-2 py-1.5 font-mono text-[11px] select-all"
                data-testid="issued-ingest-token"
              >
                {issued.token}
              </code>
              <Button ref={copyRef} variant="outline" size="sm" className="h-7 gap-1 text-[11.5px]" onClick={() => void copy()}>
                {copied ? <Check className="w-3 h-3" strokeWidth={1.5} /> : <Copy className="w-3 h-3" strokeWidth={1.5} />}
                {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
            <div className="text-[11px] text-muted-foreground" data-testid="issued-token-guidance">
              {issued.credential.ingest_mode === 'direct_ocsf' ? (
                <>
                  Send pre-normalized <Term id="ocsf">OCSF</Term> events with <span className="font-mono">Authorization: Bearer &lt;token&gt;</span> to{' '}
                  <span className="font-mono break-all">{endpoints.directOcsfUrl}</span>. Search for{' '}
                  <span className="font-mono">metadata.log_source={issued.credential.route_key}</span>.
                </>
              ) : (
                <>
                  Send it as <span className="font-mono">Authorization: Splunk &lt;token&gt;</span> (<Term id="hec">HEC</Term>,{' '}
                  <span className="font-mono break-all">{endpoints.hecEventUrl}</span>),{' '}
                  <span className="font-mono">Authorization: Bearer &lt;token&gt;</span> (HTTP,{' '}
                  <span className="font-mono break-all">{endpoints.httpIngestUrl}</span>), or the same Bearer header to{' '}
                  <span className="font-mono break-all">{endpoints.otlpLogsUrl}</span>. Before a parser exists, search for{' '}
                  <span className="font-mono">metadata.log_source={issued.credential.route_key}</span>.
                </>
              )}
            </div>
          </>
        ) : (
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1" htmlFor="ingest-token-name">
                Name
              </label>
              <Input
                id="ingest-token-name"
                ref={nameRef}
                value={name}
                maxLength={100}
                placeholder="fw-edge-01"
                className="h-8 font-mono text-[12px]"
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1" htmlFor="ingest-token-source">
                Source
              </label>
              <SourcePicker
                id="ingest-token-source"
                label="Source"
                sources={sources}
                value={sourceId}
                onChange={setSourceId}
              />
            </div>
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1" htmlFor="ingest-token-mode">
                Ingest mode
              </label>
              <Select value={ingestMode} onValueChange={(v) => setIngestMode(v as IngestMode)}>
                <SelectTrigger id="ingest-token-mode" aria-label="Ingest mode" className="h-8 px-2.5 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="standard">
                    Standard (HEC, HTTP, OTLP)
                  </SelectItem>
                  <SelectItem value="direct_ocsf">
                    Direct OCSF (/v1/direct-ocsf)
                  </SelectItem>
                </SelectContent>
              </Select>
              <p className="mt-1 text-[10.5px] text-muted-foreground">
                {ingestMode === 'direct_ocsf'
                  ? 'For senders that already emit OCSF 1.x events (e.g. Tenzir, Cribl Stream). Immutable once issued.'
                  : 'Routes raw events through this source’s parser, pipelines, and enrichments.'}
              </p>
            </div>
            {ingestMode === 'direct_ocsf' && (
              <div className="rounded-sm border border-border bg-muted/20 px-2.5 py-2 space-y-1.5 text-[11px]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <Checkbox
                    checked={skipEnrichment}
                    onCheckedChange={(checked) => setSkipEnrichment(Boolean(checked))}
                  />
                  <span>Skip enrichments (keep sender-supplied enrichments)</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <Checkbox
                    checked={skipPipelines}
                    onCheckedChange={(checked) => setSkipPipelines(Boolean(checked))}
                  />
                  <span>Skip source pipelines</span>
                </label>
              </div>
            )}
            {create.error && (
              <div className="text-[11px] text-destructive" role="alert">
                {errorText(create.error)}
              </div>
            )}
          </form>
        )}
      </div>
    </DetailSheet>
  );
}

/** Shows a rotated token's new value once. */
function RotatedTokenDialog({ issued, onClose }: { issued: IssuedIngestToken | null; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const close = () => {
    setCopied(false);
    onClose();
  };
  return (
    <Dialog open={issued !== null} onOpenChange={(open) => !open && close()}>
      <DialogContent className="max-w-md gap-0 p-0" data-testid="rotated-ingest-token-dialog">
        <DialogHeader className="border-b border-border px-5 py-4">
          <DialogTitle className="flex items-center gap-2">
            <RotateCcw className="w-4 h-4 text-muted-foreground" strokeWidth={1.5} /> Token rotated
          </DialogTitle>
          <DialogDescription>
            Copy the new token now. It is shown once. The old value
            {issued?.replaced ? (
              <>
                {' '}(<span className="font-mono">{issued.replaced.token_prefix}…</span>)
              </>
            ) : null}{' '}
            is refused within a few seconds.
          </DialogDescription>
        </DialogHeader>
        {issued && (
          <div className="px-5 py-4 space-y-2">
            <div className="text-[11px] text-muted-foreground">
              <span className="font-mono text-foreground">{issued.credential.name}</span>
              <span className="mx-1.5">→</span>
              <span className="font-mono text-foreground">{issued.credential.route_key}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <code
                className="flex-1 min-w-0 break-all rounded-sm border border-border bg-muted/40 px-2 py-1.5 font-mono text-[11px] select-all"
                data-testid="rotated-ingest-token"
              >
                {issued.token}
              </code>
              <Button
                variant="outline"
                size="sm"
                className="h-7 gap-1 text-[11.5px]"
                onClick={() => {
                  void copyToken(issued.token, setCopied);
                }}
              >
                {copied ? <Check className="w-3 h-3" strokeWidth={1.5} /> : <Copy className="w-3 h-3" strokeWidth={1.5} />}
                {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
          </div>
        )}
        <DialogFooter className="border-t border-border px-5 py-3">
          <Button size="sm" className="h-8 text-[11.5px]" onClick={close}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** What is being bound: a named token, or the install token. */
type BindTarget = { kind: 'token'; token: IngestToken } | { kind: 'install' };

function BindDialog({
  target,
  onClose,
  sources,
}: {
  target: BindTarget | null;
  onClose: () => void;
  sources: BindableSource[];
}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [sourceId, setSourceId] = useState('');
  const bind = useMutation({
    mutationFn: async (source: string): Promise<void> => {
      if (target?.kind === 'token') await api.ingestTokens.bind(target.token.credential_id, source);
      else await api.ingestTokens.bindInstallToken(source);
    },
    onSuccess: () => {
      toast({ title: 'Token bound', description: 'nano/spool ingest accepts it within a few seconds.' });
      setSourceId('');
      onClose();
    },
    onSettled: () => void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY }),
  });
  const label = target?.kind === 'token' ? target.token.name : 'Install token (legacy)';
  return (
    <Dialog
      open={target !== null}
      onOpenChange={(open) => {
        if (!open) {
          setSourceId('');
          bind.reset();
          onClose();
        }
      }}
    >
      <DialogContent className="max-w-md gap-0 p-0" data-testid="bind-ingest-token-dialog">
        <DialogHeader className="border-b border-border px-5 py-4">
          <DialogTitle className="flex items-center gap-2">
            <Link2 className="w-4 h-4 text-muted-foreground" strokeWidth={1.5} /> Bind this token to a source
          </DialogTitle>
          <DialogDescription>
            {target?.kind === 'install' ? (
              <>
                Pick the source every <span className="font-mono text-foreground">{label}</span> sender feeds: every
                event it sends lands there, whatever sourcetype it declares. This ends legacy multiplex mode; senders
                that send several log types need one named token per type first. The binding never changes.
              </>
            ) : (
              <>
                <span className="font-mono text-foreground">{label}</span> is refused until it is bound. Pick the source
                its sender feeds: every event it sends lands there, whatever sourcetype it declares. The binding never
                changes.
              </>
            )}
          </DialogDescription>
        </DialogHeader>
        <div className="px-5 py-4 space-y-2">
          <SourcePicker id="bind-token-source" label="Source" sources={sources} value={sourceId} onChange={setSourceId} />
          {bind.error && (
            <div className="text-[11px] text-destructive" role="alert">
              {errorText(bind.error)}
            </div>
          )}
        </div>
        <DialogFooter className="border-t border-border px-5 py-3">
          <Button variant="outline" size="sm" className="h-8 text-[11.5px]" onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="sm"
            className="h-8 text-[11.5px]"
            disabled={!sourceId || bind.isPending}
            onClick={() => bind.mutate(sourceId)}
          >
            {bind.isPending ? 'Binding…' : 'Bind'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * On-demand right-side sheet with copy-paste HTTP/HEC send snippets and a
 * collapsed external forwarder (Vector) multi-sink example. Keeps the main
 * Credentials token table focused and free of raw config walls.
 */
function SendDataSheet({
  open,
  onOpenChange,
  sources,
  tokens,
  canManage,
  onIssue,
  endpoint,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sources: BindableSource[];
  tokens: IngestToken[];
  canManage: boolean;
  onIssue: (sourceId: string) => void;
  endpoint?: IngestEndpoint | null;
}) {
  const [sourceId, setSourceId] = useState('');
  const [forwarderOpen, setForwarderOpen] = useState(false);
  const source = sources.find((s) => s.source_id === sourceId) ?? null;
  const endpoints = resolveSnippetEndpoints(endpoint);
  const bound = source ? tokens.filter((t) => t.state === 'active' && t.source_id === source.source_id) : [];
  const hasDirectOcsfToken = bound.some((t) => t.ingest_mode === 'direct_ocsf');
  // The aggregator example: the sources that already have tokens, else the
  // picked one plus the next source, so it always shows two log types.
  const aggregatorSources = useMemo(() => {
    const withTokens = sources.filter((s) => tokens.some((t) => t.state === 'active' && t.source_id === s.source_id));
    if (withTokens.length >= 2) return withTokens;
    const picked = source ? [source] : [];
    const rest = sources.filter((s) => !picked.some((p) => p.source_id === s.source_id));
    return [...picked, ...rest].slice(0, 2);
  }, [sources, tokens, source]);

  return (
    <DetailSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title="Send data snippets"
      description="Pick a push source to copy ready-to-run HTTP, HEC, or Direct OCSF commands. One token per source: the token decides where events land."
      data-testid="send-data-sheet"
    >
      <div className="space-y-4" data-testid="send-data-section">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex-1 min-w-[220px]">
            <SourcePicker id="send-data-source" label="Send data to" sources={sources} value={sourceId} onChange={setSourceId} />
          </div>
          {source && canManage && (
            <Button
              size="sm"
              variant="outline"
              className="h-8 gap-1.5 text-[11.5px]"
              onClick={() => {
                onOpenChange(false);
                onIssue(source.source_id);
              }}
            >
              <Plus className="w-3 h-3" strokeWidth={1.5} /> Token for {source.route_key}
            </Button>
          )}
        </div>

        {source ? (
          <div className="space-y-3">
            <div className="text-[11.5px] text-muted-foreground tabular-nums" data-testid="send-data-tokens">
              {bound.length
                ? `${bound.length} token${bound.length === 1 ? '' : 's'} bound: ${bound.map((t) => `${t.name} (${t.token_prefix}…)`).join(', ')}`
                : 'No token bound to this source yet.'}
            </div>
            <div className="space-y-2.5">
              <Snippet
                title={`HEC: ${endpoints.hecEventUrl} ($${tokenEnvVar(source)})`}
                body={hecCurl(endpoints, source)}
                testId="snippet-hec"
              />
              <Snippet
                title={`HTTP: ${endpoints.httpIngestUrl} ($${tokenEnvVar(source)})`}
                body={httpCurl(endpoints, source)}
                testId="snippet-http"
              />
              <Snippet
                title={`Direct OCSF${hasDirectOcsfToken ? '' : ' (requires direct_ocsf token)'}: ${endpoints.directOcsfUrl} ($${tokenEnvVar(source)})`}
                body={directOcsfCurl(endpoints, source)}
                testId="snippet-direct-ocsf"
              />
            </div>
          </div>
        ) : (
          <div className="py-6 text-[12px] text-muted-foreground">
            Select a source above to generate HTTP, HEC, and Direct OCSF copy-paste snippets.
          </div>
        )}

        {aggregatorSources.length > 0 && (
          <div className="border-t border-border pt-3">
            <Collapsible open={forwarderOpen} onOpenChange={setForwarderOpen}>
              <CollapsibleTrigger
                type="button"
                data-testid="toggle-external-forwarder-snippet"
                className="flex items-center gap-1.5 text-[11.5px] text-muted-foreground hover:text-foreground"
              >
                <ChevronRight className={cn('w-3.5 h-3.5 transition-transform', forwarderOpen && 'rotate-90')} />
                <span>External HEC forwarder config (multi-source)</span>
              </CollapsibleTrigger>
              <CollapsibleContent className="mt-2.5">
                <Snippet
                  title="External HEC forwarder: one output per log type"
                  body={vectorAggregator(endpoints, aggregatorSources)}
                  testId="snippet-vector-aggregator"
                />
              </CollapsibleContent>
            </Collapsible>
          </div>
        )}
      </div>
    </DetailSheet>
  );
}

/** An upgraded installation keeps accepting an install token that a new one refuses (NAN-6309). */
const UPGRADE_GRACE =
  'If you upgraded from an older version, nano may still accept the install token for now. SIEM Health then shows a warning.';

type TokenStateFilter = 'all' | 'active' | 'unbound' | 'revoked';
const TOKEN_PAGE_SIZES = [10, 25, 50] as const;

export function IngestTokensPanel() {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('settings:system');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [searchQuery, setSearchQuery] = useState('');
  const [stateFilter, setStateFilter] = useState<TokenStateFilter>('all');
  const [pageSize, setPageSize] = useState<number>(10);
  const [page, setPage] = useState<number>(1);
  const [snippetsOpen, setSnippetsOpen] = useState(false);
  const [issue, setIssue] = useState<{ sourceId?: string } | null>(null);
  const [bindTarget, setBindTarget] = useState<BindTarget | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<IngestToken | null>(null);
  const [rotateTarget, setRotateTarget] = useState<IngestToken | null>(null);
  const [rotated, setRotated] = useState<IssuedIngestToken | null>(null);
  const [installConfirm, setInstallConfirm] = useState<boolean | null>(null);
  const [strictConfirm, setStrictConfirm] = useState(false);

  const list = useQuery({
    queryKey: INGEST_TOKENS_QUERY_KEY,
    queryFn: () => api.ingestTokens.list(),
    // "Last used" and request counts are sampled server-side every 30 s.
    refetchInterval: 30_000,
  });

  const endpointQuery = useQuery({
    queryKey: ['ingest-endpoint'],
    queryFn: () => api.getIngestEndpoint(),
    staleTime: 60_000,
    retry: false,
  });

  const revoke = useMutation({
    mutationFn: (id: string) => api.ingestTokens.revoke(id),
    onSuccess: (token) => {
      toast({ title: 'Ingest token revoked', description: `${token.name} is refused within a few seconds.` });
    },
    onError: (error) => toast({ title: 'Revoke failed', description: errorText(error), variant: 'destructive' }),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY }),
  });

  const rotate = useMutation({
    mutationFn: (id: string) => {
      // Drop any earlier one-time value before a new rotation starts.
      setRotated(null);
      return api.ingestTokens.rotate(id);
    },
    onSuccess: (result) => setRotated(result),
    onError: (error) => toast({ title: 'Rotate failed', description: errorText(error), variant: 'destructive' }),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY }),
  });

  const strict = useMutation({
    mutationFn: () => api.ingestTokens.setInstallTokenStrict(),
    onSuccess: () =>
      toast({ title: 'Legacy multiplex mode ended', description: `The install token is refused until it is bound. ${UPGRADE_GRACE}` }),
    onError: (error) => toast({ title: 'Update failed', description: errorText(error), variant: 'destructive' }),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY }),
  });

  const install = useMutation({
    mutationFn: (enabled: boolean) => api.ingestTokens.setInstallTokenEnabled(enabled),
    onError: (error) => toast({ title: 'Update failed', description: errorText(error), variant: 'destructive' }),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY }),
  });

  const rawTokens = list.data?.tokens;
  const installTokenData = list.data?.install_token;

  const filteredTokens = useMemo(() => {
    const tokensList = rawTokens ?? [];
    const q = searchQuery.trim().toLowerCase();
    return tokensList.filter((t) => {
      if (stateFilter !== 'all' && t.state !== stateFilter) return false;
      if (!q) return true;
      const hay = [
        t.name,
        t.token_prefix,
        t.route_key ?? '',
        t.source_name ?? '',
        t.state,
        t.ingest_mode ?? 'standard',
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [rawTokens, searchQuery, stateFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredTokens.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pageStart = (safePage - 1) * pageSize;
  const pagedTokens = useMemo(
    () => filteredTokens.slice(pageStart, pageStart + pageSize),
    [filteredTokens, pageStart, pageSize],
  );

  // Show the legacy install token row on page 1 when it matches the active
  // search query and status filter (so searching for a named token hides it).
  const showInstallRow = useMemo(() => {
    if (!installTokenData || safePage !== 1) return false;
    if (stateFilter === 'active' && installTokenData.state !== 'active') return false;
    if (stateFilter === 'unbound' && installTokenData.state !== 'unbound' && installTokenData.state !== 'legacy_multiplex') return false;
    if (stateFilter === 'revoked') return false;
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    const hay = [
      installTokenData.name,
      'VECTOR_AUTH_TOKEN',
      installTokenData.route_key ?? '',
      installTokenData.source_name ?? '',
      installTokenData.state,
    ]
      .join(' ')
      .toLowerCase();
    return hay.includes(q);
  }, [installTokenData, safePage, stateFilter, searchQuery]);

  if (list.isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <LoadingIcon variant="parse" className="w-5 h-5 text-muted-foreground" />
      </div>
    );
  }
  if (list.error || !list.data) {
    return (
      <div className="text-[12px] text-destructive" role="alert">
        {errorText(list.error)}
      </div>
    );
  }

  const { tokens, install_token: installToken } = list.data;
  const sources = list.data.sources ?? [];
  const count = (state: string) => tokens.filter((t) => t.state === state).length;
  const activeCount = count('active');
  const unbound = count('unbound');
  const revokedCount = count('revoked');
  const installUnbound = installToken.state === 'unbound';
  const installLegacy = installToken.state === 'legacy_multiplex';
  const installPublic = installToken.state === 'public_refused';
  const undelivered = list.data.delivery === 'none';

  const stateTabs: FilterTabOption<TokenStateFilter>[] = [
    { value: 'all', label: 'All', count: tokens.length },
    { value: 'active', label: 'Active', count: activeCount },
    ...(unbound > 0 ? [{ value: 'unbound' as const, label: 'Unbound', count: unbound }] : []),
    ...(revokedCount > 0 ? [{ value: 'revoked' as const, label: 'Revoked', count: revokedCount }] : []),
  ];

  const showingFrom = filteredTokens.length === 0 ? 0 : pageStart + 1;
  const showingTo = Math.min(pageStart + pageSize, filteredTokens.length);

  return (
    <div className="space-y-3" data-testid="ingest-tokens-panel">
      {undelivered && (
        <Notice
          tone="warning"
          icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
          role="alert"
          data-testid="token-delivery-alert"
        >
          <span>
            Token delivery to nano/spool ingest is not configured (<span className="font-mono">NANO_INGEST_TOKENS_DELIVERY</span>),
            so named tokens cannot be issued.
          </span>
        </Notice>
      )}

      {installPublic && (
        <Notice
          tone="danger"
          icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
          role="alert"
          data-testid="public-install-token-alert"
        >
          <span>
            The install token (<span className="font-mono">VECTOR_AUTH_TOKEN</span>) is a publicly known default, so
            nano refuses it (HTTP 401). {UPGRADE_GRACE} Re-run <span className="font-mono">install.sh</span> or{' '}
            <span className="font-mono">nano upgrade</span> to replace it, then move senders to named tokens.
          </span>
        </Notice>
      )}

      {installLegacy && (
        <Notice
          tone="warning"
          icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
          role="alert"
          data-testid="legacy-multiplex-alert"
          actions={canManage ? (
            <>
              <Button
                variant="outline"
                size="sm"
                className="h-7 px-2 text-[11.5px]"
                onClick={() => setBindTarget({ kind: 'install' })}
              >
                Bind to a source
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="h-7 px-2 text-[11.5px]"
                disabled={strict.isPending}
                onClick={() => setStrictConfirm(true)}
              >
                Stop multiplexing
              </Button>
            </>
          ) : undefined}
        >
          <span>
            Deprecated: the install token (<span className="font-mono">VECTOR_AUTH_TOKEN</span>) is in{' '}
            <Term id="legacy-multiplex">legacy multiplex mode</Term>. Every sender shares it and names its source with{' '}
            <span className="font-mono">X-Source-Type</span> or <span className="font-mono">sourcetype</span>, so revoking it cuts them all off. Give each sender its own
            token.
          </span>
        </Notice>
      )}

      {(unbound > 0 || installUnbound) && (
        <Notice
          tone="warning"
          icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
          role="alert"
          data-testid="unbound-tokens-alert"
        >
          <span>
            {unbound + (installUnbound ? 1 : 0)} token{unbound + (installUnbound ? 1 : 0) === 1 ? ' is' : 's are'} not
            bound to a source and {unbound + (installUnbound ? 1 : 0) === 1 ? 'is' : 'are'} refused (HTTP 401). Bind
            each one to its sender&apos;s source.
            {installUnbound && <> {UPGRADE_GRACE}</>}
          </span>
        </Notice>
      )}

      <section aria-label="Ingest tokens">
        <div className="flex items-center gap-2 pb-3 flex-wrap">
          <InputGroup icon={Search}>
            <Input
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search tokens, sources, prefixes…"
              aria-label="Search ingest tokens"
              className="h-8 w-[240px] text-[12px]"
            />
          </InputGroup>
          <FilterTabs
            aria-label="Filter tokens by state"
            value={stateFilter}
            onValueChange={(next) => {
              setStateFilter(next);
              setPage(1);
            }}
            options={stateTabs}
          />
          <div className="flex-1" />
          {sources.length > 0 && (
            <Button
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 text-[12px]"
              onClick={() => setSnippetsOpen(true)}
              data-testid="open-send-snippets"
            >
              <Code2 className="w-3 h-3" strokeWidth={1.5} /> Snippets
            </Button>
          )}
          {canManage && !undelivered && (
            <Button size="sm" className="h-8 gap-1.5 text-[12px]" onClick={() => setIssue({})}>
              <Plus className="w-3 h-3" strokeWidth={1.5} /> New token
            </Button>
          )}
        </div>

        <Table
          density="compact"
          bleed
          wrapperClassName="focus:outline-none focus-visible:ring-1 focus-visible:ring-primary"
          wrapperProps={{
            tabIndex: 0,
            role: 'region',
            'aria-label': 'Ingest tokens table',
          }}
        >
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Name</TableHead>
              <TableHead scope="col">Source</TableHead>
              <TableHead scope="col">Prefix</TableHead>
              <TableHead scope="col">State</TableHead>
              <TableHead scope="col" className="text-right">Requests</TableHead>
              <TableHead scope="col">Last used (UTC)</TableHead>
              <TableHead scope="col">Created (UTC)</TableHead>
              <TableHead scope="col" className="w-36" aria-label="Actions" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {showInstallRow && (
              <TableRow className="h-9" data-testid="install-token-row">
                <TableCell className="text-[12.5px] font-medium text-foreground">{installToken.name}</TableCell>
                <TableCell>
                  {installLegacy ? (
                    <span className="font-mono text-[11px] text-warning">X-Source-Type (multiplex)</span>
                  ) : (
                    <SourceCell name={installToken.source_name} routeKey={installToken.route_key} />
                  )}
                </TableCell>
                <TableCell mono className="text-[11px] text-muted-foreground">VECTOR_AUTH_TOKEN</TableCell>
                <TableCell>
                  <TokenState state={installToken.state === 'active' ? 'enabled' : installToken.state.replace(/_/g, ' ')} />
                </TableCell>
                <TableCell mono className="text-right text-[11px] text-muted-foreground">-</TableCell>
                <TableCell mono className="text-[11px] text-muted-foreground">-</TableCell>
                <TableCell className="text-[11px] text-muted-foreground">install</TableCell>
                <TableCell className="text-right">
                  {canManage && !installPublic && (installUnbound || installLegacy) && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11.5px] text-warning"
                      onClick={() => setBindTarget({ kind: 'install' })}
                    >
                      Bind
                    </Button>
                  )}
                  {canManage && installToken.state !== 'not_configured' && !installPublic && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11.5px]"
                      disabled={install.isPending}
                      onClick={() => setInstallConfirm(!installToken.enabled)}
                    >
                      {installToken.enabled ? 'Disable' : 'Enable'}
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            )}
            {pagedTokens.map((token) => (
              <TableRow key={token.credential_id} className="h-9" data-testid="ingest-token-row">
                <TableCell className={cn(token.state === 'revoked' ? 'text-muted-foreground' : 'text-foreground')}>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="text-[12.5px] font-medium">{token.name}</span>
                    <IngestModeBadge mode={token.ingest_mode} />
                  </span>
                </TableCell>
                <TableCell>
                  {token.state === 'revoked' ? (
                    <span className="font-mono text-[11px] text-muted-foreground">{token.route_key ?? '-'}</span>
                  ) : (
                    <SourceCell
                      name={token.source_name}
                      routeKey={token.route_key}
                      tokenName={token.name}
                    />
                  )}
                </TableCell>
                <TableCell mono className="text-[11px]">{token.token_prefix}…</TableCell>
                <TableCell>
                  <TokenState state={token.state} />
                </TableCell>
                <TableCell mono className="text-right text-[11px] text-muted-foreground">
                  {(token.request_count ?? 0).toLocaleString('en-US')}
                </TableCell>
                <TableCell mono className="text-[11px] text-muted-foreground">
                  {token.state === 'revoked' ? `revoked ${shortTime(token.revoked_at)}` : shortTime(token.last_used_at)}
                </TableCell>
                <TableCell mono className="text-[11px] text-muted-foreground">{shortTime(token.created_at)}</TableCell>
                <TableCell className="text-right">
                  {canManage && token.state === 'unbound' && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11.5px] text-warning"
                      onClick={() => setBindTarget({ kind: 'token', token })}
                    >
                      Bind
                    </Button>
                  )}
                  {canManage && token.state === 'active' && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11.5px]"
                      disabled={rotate.isPending}
                      onClick={() => setRotateTarget(token)}
                    >
                      Rotate
                    </Button>
                  )}
                  {canManage && token.revocable && token.state !== 'revoked' && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11.5px] text-destructive hover:text-destructive"
                      onClick={() => setRevokeTarget(token)}
                    >
                      Revoke
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
            {!showInstallRow && pagedTokens.length === 0 && (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={8} wrap className="py-6 text-[12px] text-muted-foreground">
                  {tokens.length === 0 ? (
                    'No named tokens yet. Issue one per sender and source so each can be revoked on its own.'
                  ) : (
                    <>
                      No tokens match your filter.{' '}
                      <button
                        type="button"
                        onClick={() => {
                          setSearchQuery('');
                          setStateFilter('all');
                          setPage(1);
                        }}
                        className="text-primary hover:underline"
                      >
                        Clear filter
                      </button>
                    </>
                  )}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>

        {filteredTokens.length > 0 && (
          <div
            className="flex items-center gap-x-4 gap-y-2 border-t border-border pt-3 text-[11px] text-muted-foreground flex-wrap"
            data-testid="ingest-tokens-pagination"
          >
            <span className="tabular-nums">
              Showing {showingFrom}–{showingTo} of {filteredTokens.length} named token{filteredTokens.length === 1 ? '' : 's'}
            </span>
            <div className="flex items-center gap-2">
              {filteredTokens.length > TOKEN_PAGE_SIZES[0] && (
                <div className="flex items-center gap-1.5">
                  <span>Rows</span>
                  <Select
                    value={String(pageSize)}
                    onValueChange={(v) => {
                      setPageSize(Number(v));
                      setPage(1);
                    }}
                  >
                    <SelectTrigger className="h-7 w-[64px] px-2 text-[11px]" aria-label="Rows per page">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TOKEN_PAGE_SIZES.map((n) => (
                        <SelectItem key={n} value={String(n)} className="font-mono">
                          {n}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              {totalPages > 1 && (
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2 text-[11px] gap-0.5"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    data-testid="tokens-page-prev"
                  >
                    <ChevronLeft className="w-3 h-3" /> Prev
                  </Button>
                  <span className="tabular-nums px-1.5 text-foreground" data-testid="tokens-page-indicator">
                    {safePage} / {totalPages}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2 text-[11px] gap-0.5"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    data-testid="tokens-page-next"
                  >
                    Next <ChevronRight className="w-3 h-3" />
                  </Button>
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      <SendDataSheet
        open={snippetsOpen}
        onOpenChange={setSnippetsOpen}
        sources={sources}
        tokens={tokens}
        canManage={canManage && !undelivered}
        onIssue={(sourceId) => setIssue({ sourceId })}
        endpoint={endpointQuery.data}
      />

      {canManage && issue !== null && (
        <IssueTokenDialog
          key={issue.sourceId ?? 'new'}
          open
          onOpenChange={(open) => {
            if (!open) setIssue(null);
          }}
          sources={sources}
          initialSourceId={issue.sourceId}
          endpoint={endpointQuery.data}
        />
      )}

      {canManage && <BindDialog target={bindTarget} onClose={() => setBindTarget(null)} sources={sources} />}

      <RotatedTokenDialog
        issued={rotated}
        onClose={() => {
          // The one-time value lives in the mutation state too: discard both.
          setRotated(null);
          rotate.reset();
        }}
      />

      <ConfirmDialog
        open={rotateTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRotateTarget(null);
        }}
        title="Rotate ingest token"
        icon={<RotateCcw className="w-4 h-4 text-warning" strokeWidth={1.5} />}
        description={
          rotateTarget ? (
            <>
              A new value is issued for <span className="font-mono text-foreground">{rotateTarget.name}</span> (same
              source, <span className="font-mono">{rotateTarget.route_key}</span>). The current value (
              <span className="font-mono">{rotateTarget.token_prefix}…</span>) is refused within a few seconds, so
              update the sender right after.
            </>
          ) : undefined
        }
        confirmLabel="Rotate"
        variant="warning"
        onConfirm={() => {
          if (rotateTarget) {
            rotate.reset();
            rotate.mutate(rotateTarget.credential_id);
          }
          setRotateTarget(null);
        }}
      />

      <ConfirmDialog
        open={strictConfirm}
        onOpenChange={setStrictConfirm}
        title="Stop sharing the install token"
        icon={<AlertTriangle className="w-4 h-4 text-warning" strokeWidth={1.5} />}
        description={
          <>
            Within a few seconds, nano refuses every sender that uses{' '}
            <span className="font-mono text-foreground">VECTOR_AUTH_TOKEN</span> on the HEC, HTTP and <Term id="otlp">OTLP</Term> endpoints, until
            you tie the token to one source. {UPGRADE_GRACE}{' '}
            Built-in <Term id="collector">collectors</Term> use their own credential and keep working. Give each sender its own token first. This
            can&apos;t be undone.
          </>
        }
        confirmLabel="Stop multiplexing"
        variant="warning"
        onConfirm={() => {
          strict.mutate();
          setStrictConfirm(false);
        }}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null);
        }}
        title="Revoke ingest token"
        icon={<ShieldOff className="w-4 h-4 text-destructive" strokeWidth={1.5} />}
        description={
          revokeTarget ? (
            <>
              Senders using <span className="font-mono text-foreground">{revokeTarget.name}</span> (
              <span className="font-mono">{revokeTarget.token_prefix}…</span>) are refused within a few seconds. Events
              already accepted stay searchable. This cannot be undone.
            </>
          ) : undefined
        }
        confirmLabel="Revoke"
        variant="danger"
        onConfirm={() => {
          if (revokeTarget) revoke.mutate(revokeTarget.credential_id);
          setRevokeTarget(null);
        }}
      >
        {revokeTarget && (revokeTarget.route_key || revokeTarget.source_name) ? (
          <div
            data-testid="revoke-token-impact"
            className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2 space-y-1 text-[11.5px]"
          >
            <div className="font-medium text-foreground">What stops receiving events</div>
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-muted-foreground">
              {revokeTarget.source_name && (
                <span className="text-foreground">{revokeTarget.source_name}</span>
              )}
              {revokeTarget.route_key && (
                <span className="font-mono text-[11px] text-foreground/80">
                  {revokeTarget.route_key}
                </span>
              )}
              {(revokeTarget.request_count ?? 0) > 0 && (
                <span className="font-mono text-[10.5px] tabular-nums">
                  ({(revokeTarget.request_count ?? 0).toLocaleString('en-US')} requests recorded)
                </span>
              )}
            </div>
          </div>
        ) : null}
      </ConfirmDialog>

      <ConfirmDialog
        open={installConfirm !== null}
        onOpenChange={(open) => {
          if (!open) setInstallConfirm(null);
        }}
        title={installConfirm ? 'Enable the install token' : 'Disable the install token'}
        icon={<AlertTriangle className="w-4 h-4 text-warning" strokeWidth={1.5} />}
        description={
          installConfirm ? (
            installToken.mode === 'legacy_multiplex' ? (
              <>
                Senders using <span className="font-mono text-foreground">VECTOR_AUTH_TOKEN</span> are accepted again,
                routed by the source type they declare (legacy multiplex, deprecated).
              </>
            ) : installToken.route_key ? (
              <>
                Senders using <span className="font-mono text-foreground">VECTOR_AUTH_TOKEN</span> are accepted again;
                their events land in <span className="font-mono text-foreground">{installToken.route_key}</span>.
              </>
            ) : (
              `The install token stays refused until it is bound to a source. ${UPGRADE_GRACE}`
            )
          ) : (
            <>
              Senders using <span className="font-mono text-foreground">VECTOR_AUTH_TOKEN</span> are refused on the
              nano/spool HEC, HTTP, and OTLP ingest endpoints within a few seconds. Built-in collector integrations use
              their own platform credential and keep delivering. Move every sender to a named token first.
            </>
          )
        }
        confirmLabel={installConfirm ? 'Enable' : 'Disable'}
        variant={installConfirm ? 'default' : 'warning'}
        onConfirm={() => {
          if (installConfirm !== null) install.mutate(installConfirm);
          setInstallConfirm(null);
        }}
      />
    </div>
  );
}

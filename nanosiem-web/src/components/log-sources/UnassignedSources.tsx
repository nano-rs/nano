// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Unassigned sources (NAN-4912 phase 2; main's NAN-4847 A on the ClickHouse
 * product). Two kinds of traffic with no log source:
 *
 *  - source keys arriving in the last 24 h that no source claims (typically
 *    senders multiplexing over the legacy install token, or the
 *    unauthenticated OTLP / Vector-native lanes). "Create source" makes a draft
 *    whose key is exactly that key: no token is issued, rotated or rebound, so
 *    the sender keeps working and its events now land in the new source;
 *  - unbound tokens (their source was deleted; Vector refuses them). "Assign"
 *    creates a draft source and binds the SAME token to it, so the sender's
 *    configuration stays valid.
 */

import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Hammer, KeyRound, Plus, Radio } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { IngestToken } from '@/lib/api/ingest-tokens';
import { UNASSIGNED_SOURCES_QUERY_KEY } from '@/lib/api/log-source-connect';
import type { QuarantinedFingerprintEntry } from '@/lib/api/parsers-forge';
import { Term } from '@/components/ui/term';
import {
  ConvertUnassignedDialog,
  SOURCE_KEY_RE,
  type ConvertUnassignedTarget,
} from './ConvertUnassignedDialog';

export { SOURCE_KEY_RE };

/** Mirrors nanosiem-api-lib SOURCE_INVENTORY_CAPS (live source inventory admission). */
const INVENTORY_CAPS = ['search:execute', 'log_sources:create', 'detections:view', 'source_scopes:view'];

function relative(iso?: string | null): string {
  if (!iso) return '-';
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function compact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

/**
 * An unbound token with sampled traffic (requests counted or a last use seen).
 * The sample is approximate (one Vector scrape every 30 s, accepted requests
 * only), so a token WITHOUT sampled traffic may still be live: it is collapsed
 * into a visible disclosure row, never dropped.
 */
export function isUsedToken(t: Pick<IngestToken, 'request_count' | 'last_used_at'>): boolean {
  return (t.request_count ?? 0) > 0 || Boolean(t.last_used_at);
}

function truncateSamplePreview(raw: string, maxChars = 160): string {
  const single = raw.replace(/\s+/g, ' ').trim();
  return single.length <= maxChars ? single : `${single.slice(0, maxChars - 1)}…`;
}

export interface UnassignedSourcesProps {
  /** Quarantined unknown log shapes from Etch (`NAN-6185`) merged inline without a second heavy card. */
  quarantinedEntries?: QuarantinedFingerprintEntry[];
  /** Active Etch synthesis provider summary so confirmation dialogs disclose whether an LLM will run (`Fable P2-4`). */
  providerSummary?: { modeLabel: string; detail: string; isOffline: boolean } | null;
  /** Invoked after a quarantined shape is forged & promoted so parent queries refresh. */
  onForged?: () => void;
}

export function UnassignedSources({
  quarantinedEntries = [],
  providerSummary = null,
  onForged,
}: UnassignedSourcesProps = {}) {
  const { hasPermission } = useAuth();
  const navigate = useNavigate();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const canCreate = hasPermission('log_sources:create');
  const canCreateParser = hasPermission('parsers:create');
  const canEditParser = hasPermission('parsers:edit');
  const canBind = canCreate && hasPermission('settings:system');
  // Unassigned keys are live source inventory: the server admits only
  // principals holding one of the inventory capabilities (as /api/source-types).
  const canSeeInventory = INVENTORY_CAPS.some((cap) => hasPermission(cap));
  const [target, setTarget] = useState<ConvertUnassignedTarget | null>(null);
  const [showQuiet, setShowQuiet] = useState(false);
  const [confirmForgeEntry, setConfirmForgeEntry] = useState<QuarantinedFingerprintEntry | null>(null);
  const [forgingFingerprint, setForgingFingerprint] = useState<string | null>(null);
  const [openingAddSourceFp, setOpeningAddSourceFp] = useState<string | null>(null);
  const [forgeProgress, setForgeProgress] = useState<string | null>(null);
  const forgeAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      forgeAbortRef.current?.abort();
    };
  }, []);

  const query = useQuery({
    queryKey: UNASSIGNED_SOURCES_QUERY_KEY,
    queryFn: () => api.logSourceConnect.listUnassigned(),
    refetchInterval: 30_000,
    retry: 1,
    enabled: canSeeInventory,
  });

  // Lazily resolve full sample_lines on demand when the list page loaded lightweight status
  // (`includeSamples: false`, `Fable P2-6`). Never fall back to truncated `sample_preview`
  // (`Fable R2 P2-3`) so synthesis/Add Source never operates on a clipped 240-byte fragment.
  const resolveQuarantineSamples = async (
    entry: QuarantinedFingerprintEntry,
  ): Promise<
    | { ok: true; samples: string[] }
    | { ok: false; reason: 'empty' | 'error'; message?: string }
  > => {
    const inline = (entry.sample_lines ?? []).filter((s) => s.trim().length > 0);
    if (inline.length > 0) return { ok: true, samples: inline };
    try {
      const fullStatus = await api.parsersForge.status({ includeSamples: true });
      const matched = (fullStatus.quarantined_entries ?? []).find(
        (e) =>
          e.fingerprint === entry.fingerprint &&
          (e.source_hint ?? '') === (entry.source_hint ?? ''),
      );
      const fetched = (matched?.sample_lines ?? []).filter((s) => s.trim().length > 0);
      if (fetched.length > 0) return { ok: true, samples: fetched };
      return { ok: false, reason: 'empty' };
    } catch (err) {
      return {
        ok: false,
        reason: 'error',
        message: err instanceof Error ? err.message : undefined,
      };
    }
  };

  const handleOpenInAddSource = async (entry: QuarantinedFingerprintEntry) => {
    setOpeningAddSourceFp(entry.fingerprint);
    try {
      const resolved = await resolveQuarantineSamples(entry);
      if (!resolved.ok) {
        toast({
          title:
            resolved.reason === 'error'
              ? 'Failed to load quarantined samples'
              : 'No sample payloads available',
          description:
            resolved.reason === 'error'
              ? resolved.message ||
                'Could not fetch full sample payloads for this fingerprint. Please try again.'
              : `Fingerprint ${entry.fingerprint} has no buffered full sample payloads available.`,
          variant: 'destructive',
        });
        return;
      }
      navigate('/ingestion/log-sources/new', {
        state: {
          quarantineSamples: resolved.samples,
          quarantineFingerprint: entry.fingerprint,
          sourceHint: entry.source_hint ?? '',
        },
      });
    } finally {
      setOpeningAddSourceFp(null);
    }
  };

  const handleForgeQuarantined = async (entry: QuarantinedFingerprintEntry) => {
    forgeAbortRef.current?.abort();
    const ctrl = new AbortController();
    forgeAbortRef.current = ctrl;
    setForgingFingerprint(entry.fingerprint);
    setForgeProgress('Loading quarantined samples…');
    try {
      const resolved = await resolveQuarantineSamples(entry);
      if (!resolved.ok) {
        toast({
          title:
            resolved.reason === 'error'
              ? 'Failed to load quarantined samples'
              : 'No sample payloads available',
          description:
            resolved.reason === 'error'
              ? resolved.message ||
                'Could not fetch full sample payloads before forging. Please try again.'
              : `Fingerprint ${entry.fingerprint} has no buffered sample lines to forge.`,
          variant: 'destructive',
        });
        return;
      }
      setForgeProgress('Synthesizing OCSF parser…');
      const promote = canEditParser;
      const res = await api.parsersForge.synth(
        {
          samples: resolved.samples,
          source_hint: entry.source_hint ?? null,
          fingerprint: entry.fingerprint,
          promote,
        },
        {
          signal: ctrl.signal,
          onProgress: (p) => {
            if (p.message) setForgeProgress(p.message);
          },
        },
      );
      void queryClient.invalidateQueries({ queryKey: ['parsers-forge-status'] });
      void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      onForged?.();
      if (promote && res.promoted) {
        toast({
          title: `Forged & published ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
          description: `OCSF ${res.ocsf_version} verification passed and parser is live.`,
        });
      } else if (promote && !res.promoted) {
        toast({
          title: 'Publish blocked by checks',
          description: res.rejection_reason || 'Open in Add source to refine the draft.',
          variant: 'destructive',
        });
      } else {
        toast({
          title: `Built draft ${res.parser_name}`,
          description: res.verification.passed
            ? 'Passed all checks. Open in Add source to publish.'
            : res.rejection_reason || 'Review diagnostics in Add source.',
          variant: res.verification.passed ? 'default' : 'destructive',
        });
      }
    } catch (err) {
      if ((err as { code?: string }).code === 'ABORTED') return;
      toast({
        title: 'Forge failed',
        description: err instanceof Error ? err.message : 'Unable to forge quarantined source.',
        variant: 'destructive',
      });
    } finally {
      setForgingFingerprint(null);
      setForgeProgress(null);
    }
  };

  if (!canSeeInventory && quarantinedEntries.length === 0) return null;

  if (canSeeInventory && query.isError && quarantinedEntries.length === 0) {
    return (
      <div role="alert" className="py-2 text-[11.5px] text-destructive" data-testid="unassigned-error">
        Could not load unassigned sources.{' '}
        <button type="button" className="text-primary hover:underline" onClick={() => void query.refetch()}>
          Retry
        </button>
      </div>
    );
  }
  const data = query.data;
  if (!data && quarantinedEntries.length === 0) return null;
  // NAN-5770: unbound tokens with sampled traffic are listed and flagged
  // (traffic without a bound source: Vector refuses it). Tokens with no
  // sampled traffic are collapsed into one disclosure row, never hidden: the
  // usage sample misses refused requests and scrape gaps.
  const sources = data?.sources ?? [];
  const unboundTokens = data?.unbound_tokens ?? [];
  const tokens = unboundTokens.filter(isUsedToken);
  const quiet = unboundTokens.filter((t) => !isUsedToken(t));
  const removed = data?.removed_sources ?? [];
  if (
    sources.length === 0 &&
    unboundTokens.length === 0 &&
    removed.length === 0 &&
    quarantinedEntries.length === 0
  ) {
    return null;
  }
  const tokenRows = showQuiet ? [...tokens, ...quiet] : tokens;
  const totalCount = sources.length + unboundTokens.length + quarantinedEntries.length;

  return (
    <section className="pb-4 min-w-0" data-testid="unassigned-sources">
      <div className="flex items-center flex-wrap gap-x-4 gap-y-1 py-1.5 border-b border-border text-[11px] text-muted-foreground">
        <span className="inline-flex items-baseline gap-1.5">
          <span className="text-[12.5px] font-medium text-foreground">
            <Term id="unassigned-source">Unassigned</Term>
          </span>
          <span className="tabular-nums">{totalCount}</span>
        </span>
        {data && <span>Last {data.window_hours}h</span>}
        {quarantinedEntries.length > 0 && (
          <span className="tabular-nums" data-testid="unassigned-quarantined-count">
            {quarantinedEntries.length} quarantined {quarantinedEntries.length === 1 ? 'shape' : 'shapes'}
          </span>
        )}
        {removed.length > 0 && (
          <span className="tabular-nums" data-testid="unassigned-removed-count">
            {removed.length} removed
          </span>
        )}
        {data?.install_token_mode === 'legacy_multiplex' && (
          <span>
            The <Term id="install-token">install token</Term> is in <Term id="legacy-multiplex">legacy multiplex</Term> mode;
            creating a source keeps its senders working.
          </span>
        )}
      </div>
      <table className="w-full table-fixed text-[12px]">
        <tbody className="divide-y divide-border/60">
          {sources.map((s) => (
            <tr key={`key:${s.route_key}`} className="h-8 hover:bg-card/50" data-testid="unassigned-key">
              <td className="pr-2 w-[24px]">
                <Radio className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
              </td>
              <td className="py-1.5 pr-3 min-w-0">
                <div className="flex items-baseline gap-2 min-w-0">
                  <span className="font-mono text-[11.5px] text-foreground truncate" title={s.route_key}>
                    {s.route_key}
                  </span>
                  <span className="shrink-0 text-[11px] text-muted-foreground">arriving, no source</span>
                </div>
              </td>
              <td className="py-1.5 pr-2 w-[96px] font-mono text-[11px] text-muted-foreground tabular-nums truncate">
                {compact(s.events_24h)} / 24h
              </td>
              <td className="py-1.5 pr-2 w-[78px] font-mono text-[11px] text-muted-foreground truncate">
                {relative(s.last_seen)}
              </td>
              <td className="py-1.5 w-[176px] text-right">
                {!s.convertible ? (
                  <span className="inline-flex items-center gap-1 text-[11px] text-warning" title="This name has characters a source key can't use. Fix the source type on the sender.">
                    <AlertTriangle className="w-3 h-3" strokeWidth={1.5} /> fix at sender
                  </span>
                ) : (
                  canCreate && (
                    <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setTarget({ kind: 'key', source: s })}>
                      Create source
                    </Button>
                  )
                )}
              </td>
            </tr>
          ))}
          {quarantinedEntries.map((entry) => {
            const sample = entry.sample_preview ?? entry.sample_lines?.[0] ?? '';
            const busy = forgingFingerprint === entry.fingerprint;
            const openingAddSource = openingAddSourceFp === entry.fingerprint;
            const hasSamples =
              (entry.sample_lines?.length ?? 0) > 0 ||
              (entry.sample_count ?? 0) > 0 ||
              Boolean(entry.sample_preview?.trim());
            return (
              <tr
                key={`quarantine:${entry.fingerprint}`}
                className="hover:bg-card/50"
                data-testid="unassigned-quarantine-row"
              >
                <td className="pr-2 py-1.5 w-[24px] align-top">
                  <Hammer className="w-3 h-3 mt-1 text-warning" strokeWidth={1.5} />
                </td>
                <td className="py-1.5 pr-3 min-w-0">
                  <div className="flex items-baseline gap-2 min-w-0">
                    <span
                      className="font-mono text-[11.5px] text-foreground truncate max-w-[200px]"
                      title={entry.fingerprint}
                    >
                      {entry.source_hint || entry.fingerprint}
                    </span>
                    {entry.source_hint && (
                      <span
                        className="font-mono text-[10.5px] text-muted-foreground truncate max-w-[120px]"
                        title={entry.fingerprint}
                      >
                        {entry.fingerprint}
                      </span>
                    )}
                    <span className="shrink-0 text-[11px] text-warning">quarantined</span>
                  </div>
                  {sample && (
                    <div
                      className="mt-0.5 font-mono text-[10.5px] text-muted-foreground truncate"
                      title={sample.slice(0, 1000)}
                    >
                      {truncateSamplePreview(sample)}
                    </div>
                  )}
                  {busy && forgeProgress && (
                    <div
                      className="mt-0.5 inline-flex items-center gap-1.5 text-[10.5px] text-muted-foreground"
                      data-testid="unassigned-quarantine-progress"
                    >
                      <LoadingIcon className="w-2.5 h-2.5 shrink-0" />
                      <span className="truncate">{forgeProgress}</span>
                    </div>
                  )}
                </td>
                <td className="py-1.5 pr-2 w-[96px] align-top font-mono text-[11px] text-muted-foreground tabular-nums truncate">
                  {compact(entry.event_count)} ev
                </td>
                <td className="py-1.5 pr-2 w-[78px] align-top font-mono text-[11px] text-muted-foreground truncate">
                  {entry.tenant_id || 'default'}
                </td>
                <td className="py-1.5 w-[176px] align-top text-right">
                  <div className="inline-flex items-center gap-1">
                    {canCreateParser && (
                      <Button
                        type="button"
                        size="sm"
                        className="h-6 px-2 text-[11px]"
                        disabled={!hasSamples || forgingFingerprint !== null}
                        title={
                          !hasSamples
                            ? 'No buffered sample lines available'
                            : canEditParser
                              ? 'Synthesize and publish an OCSF parser with etch'
                              : 'Synthesize a draft OCSF parser with etch'
                        }
                        onClick={() => setConfirmForgeEntry(entry)}
                        data-testid={`quarantine-forge-${entry.fingerprint}`}
                      >
                        {busy ? (
                          <LoadingIcon className="w-3 h-3 mr-1" />
                        ) : (
                          <Hammer className="w-3 h-3 mr-1" strokeWidth={1.5} />
                        )}
                        Forge
                      </Button>
                    )}
                    {canCreate && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-6 px-2 text-[11px]"
                        disabled={!hasSamples || openingAddSource}
                        onClick={() => void handleOpenInAddSource(entry)}
                        data-testid={`quarantine-add-source-${entry.fingerprint}`}
                      >
                        <Plus className="w-3 h-3 mr-0.5" strokeWidth={1.5} />
                        Add source
                      </Button>
                    )}
                  </div>
                </td>
              </tr>
            );
          })}
          {removed.map((r) => (
            <tr
              key={`removed:${r.route_key}`}
              className="h-8 hover:bg-card/50 text-muted-foreground"
              data-testid="unassigned-removed"
              title={`Its source ${r.log_source_name} was deleted ${relative(r.deleted_at)}; no events since`}
            >
              <td className="pr-2 w-[24px]">
                <Radio className="w-3 h-3 text-muted-foreground/60" strokeWidth={1.5} />
              </td>
              <td className="py-1.5 pr-3 min-w-0">
                <div className="flex items-baseline gap-2 min-w-0">
                  <span className="font-mono text-[11.5px] truncate" title={r.route_key}>{r.route_key}</span>
                  <span className="shrink-0 text-[11px]">removed, source deleted {relative(r.deleted_at)}</span>
                </div>
              </td>
              <td className="py-1.5 pr-2 w-[96px] font-mono text-[11px] tabular-nums truncate">{compact(r.events_24h)} / 24h</td>
              <td className="py-1.5 pr-2 w-[78px] font-mono text-[11px] truncate">{relative(r.last_seen)}</td>
              <td className="py-1.5 w-[176px]" />
            </tr>
          ))}
          {tokenRows.map((t) => (
            <tr key={`token:${t.credential_id}`} className="h-8 hover:bg-card/50" data-testid="unassigned-token">
              <td className="pr-2 w-[24px]">
                <KeyRound className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
              </td>
              <td className="py-1.5 pr-3 min-w-0">
                <div className="flex items-baseline gap-2 min-w-0">
                  <span className="text-[11.5px] text-foreground truncate" title={t.name}>{t.name}</span>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground">{t.token_prefix}…</span>
                  <span className="truncate text-[11px] text-warning">
                    refused, source deleted{isUsedToken(t) ? ', traffic without a bound source' : ', no sampled traffic'}
                  </span>
                </div>
              </td>
              <td className="py-1.5 pr-2 w-[96px] font-mono text-[11px] text-muted-foreground tabular-nums truncate">
                {compact(t.request_count ?? 0)} req
              </td>
              <td className="py-1.5 pr-2 w-[78px] font-mono text-[11px] text-muted-foreground truncate">{relative(t.last_used_at)}</td>
              <td className="py-1.5 w-[176px] text-right">
                {canBind && (
                  <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setTarget({ kind: 'token', token: t })}>
                    Assign to new source
                  </Button>
                )}
              </td>
            </tr>
          ))}
          {quiet.length > 0 && (
            <tr className="h-8 hover:bg-card/50" data-testid="unassigned-quiet-tokens">
              <td className="pr-2 w-[24px]">
                <KeyRound className="w-3 h-3 text-muted-foreground/60" strokeWidth={1.5} />
              </td>
              <td className="py-1.5 text-[11px] text-muted-foreground" colSpan={4}>
                <button
                  type="button"
                  className="text-primary hover:underline"
                  aria-expanded={showQuiet}
                  onClick={() => setShowQuiet((v) => !v)}
                  data-testid="unassigned-quiet-toggle"
                >
                  {showQuiet ? 'Hide' : 'Show'} {quiet.length} unbound token{quiet.length === 1 ? '' : 's'} with no sampled traffic
                </button>
                <span className="ml-2">(the sample can miss refused requests)</span>{' '}
                <Link to="/ingestion/log-sources/credentials" className="text-primary hover:underline">
                  <Term nested id="ingest-credential">Ingest tokens</Term>
                </Link>
              </td>
              <td className="py-1.5 pr-3 w-[150px]" />
            </tr>
          )}
        </tbody>
      </table>
      <ConvertUnassignedDialog key={target ? (target.kind === 'key' ? target.source.route_key : target.token.credential_id) : 'none'} target={target} onClose={() => setTarget(null)} />
      <ConfirmDialog
        open={confirmForgeEntry !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmForgeEntry(null);
        }}
        title={
          canEditParser
            ? `Forge & publish parser for ${confirmForgeEntry?.source_hint || confirmForgeEntry?.fingerprint || ''}?`
            : `Build draft parser for ${confirmForgeEntry?.source_hint || confirmForgeEntry?.fingerprint || ''}?`
        }
        description={
          <>
            Buffered samples for{' '}
            <span className="font-mono text-foreground">{confirmForgeEntry?.fingerprint}</span> will be synthesized
            using{' '}
            <span className="font-medium text-foreground">
              {providerSummary
                ? `${providerSummary.modeLabel} (${providerSummary.detail})`
                : 'the active etch synthesis backend'}
            </span>
            {canEditParser
              ? ' and published live to ingest nodes if all 5 OCSF verification gates pass.'
              : ' as a draft for review.'}{' '}
            Use Add source or the Etch workbench to preview samples or choose offline mode first.
          </>
        }
        confirmLabel={canEditParser ? 'Forge & publish' : 'Build draft'}
        onConfirm={() => {
          if (confirmForgeEntry) {
            const targetEntry = confirmForgeEntry;
            setConfirmForgeEntry(null);
            void handleForgeQuarantined(targetEntry);
          }
        }}
      />
    </section>
  );
}

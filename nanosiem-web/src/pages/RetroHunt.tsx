// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-1791 — auto retro-hunt rules.
//
// A retro-hunt rule watches the threat-intel feeds and, when NEW indicators
// land, matches just that delta against historical logs — "this indicator was
// published today, and it was in your logs three weeks ago". Hits flow through
// the standard signal processor, so they show up as normal alerts/matches.
//
// This is a compact dedicated surface under /rules rather than a mode inside
// RuleEditorRedesign: a retro-hunt rule has no nPL query to edit (the whole
// editor — CodeMirror, FlowLens, test drawer, predicates — is query-shaped), so
// folding it in would mean gutting that editor. Everything else about the rule
// (list, promote/pause, matches) reuses the standard /rules surfaces.

import { Term } from '@/components/ui/term';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams, useSearchParams, Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowUpRight } from 'lucide-react';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { MetaRow, PageHeader } from '@/components/ui/page-header';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { usePivtPage } from '@/contexts/pivt-page';
import { api } from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import type { RetroHuntRun } from '@/lib/api/types';

const ARTIFACT_TYPES = ['ip', 'domain', 'hash', 'url'] as const;
// NAN-4169: the retro IOC hunt looks back 5 days by default (Chronicle-style
// IOC matches over a short window; ingest stamps cover what was known then).
const DEFAULT_LOOKBACK_DAYS = 5;
const MAX_LOOKBACK_DAYS = 365;
const DEFAULT_MAX_INDICATORS = 500;
const MAX_MAX_INDICATORS = 1000;

/** Dense form row: label on the left, control on the right. */
function Field({
  label,
  hint,
  children,
}: {
  label: React.ReactNode;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-4 py-2.5 border-b border-border/60 last:border-b-0">
      <div className="w-[220px] shrink-0 pt-1">
        <div className="text-[12px] text-foreground">{label}</div>
        {hint && (
          <div className="text-[11px] text-muted-foreground mt-0.5 leading-snug">{hint}</div>
        )}
      </div>
      <div className="flex-1 min-w-0">{children}</div>
    </div>
  );
}

const inputCls =
  'h-8 px-2.5 rounded-md border border-border bg-background text-[12px] text-foreground w-full focus:outline-none focus:ring-1 focus:ring-primary/40';

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Multi-select chip row. Empty selection = "all". */
function ChipMulti({
  options,
  selected,
  onToggle,
  allLabel,
  emptyLabel,
  loading,
  loadingLabel,
  error,
}: {
  options: string[];
  selected: string[];
  onToggle: (value: string) => void;
  allLabel: string;
  emptyLabel?: string;
  loading?: boolean;
  loadingLabel?: string;
  /** NAN-6140: the options failed to load (403 / 500); never read as "none". */
  error?: string | null;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {error ? (
        <span role="alert" className="text-[11px] text-destructive">
          {error}
        </span>
      ) : loading ? (
        <span role="status" className="text-[11px] text-muted-foreground">
          {loadingLabel ?? 'Loading…'}
        </span>
      ) : (
        options.length === 0 &&
        emptyLabel && <span className="text-[11px] text-muted-foreground">{emptyLabel}</span>
      )}
      {options.map((opt) => {
        const on = selected.includes(opt);
        return (
          <button
            key={opt}
            type="button"
            onClick={() => onToggle(opt)}
            aria-pressed={on}
            className={`h-7 px-2 rounded-md border text-[11px] font-mono transition-colors ${
              on
                ? 'border-border bg-muted text-foreground'
                : 'border-border text-muted-foreground hover:bg-foreground/5'
            }`}
          >
            {opt}
          </button>
        );
      })}
      {selected.length === 0 && options.length > 0 && (
        <span className="text-[10.5px] text-muted-foreground ml-1">{allLabel}</span>
      )}
    </div>
  );
}

export function RetroHunt() {
  const { id } = useParams<{ id: string }>();
  const isNew = !id;
  const navigate = useNavigate();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  useDocumentTitle(isNew ? 'New retro-hunt' : 'Retro-hunt');
  // NAN-4169: `?preset=ioc` (from the IOC lists page) pre-fills the retro IOC
  // hunt: every feed the tenant has, polled often enough to follow refreshes.
  const [searchParams] = useSearchParams();
  const iocPreset = isNew && searchParams.get('preset') === 'ioc';

  // --- form state ---
  const [name, setName] = useState(iocPreset ? 'Retro IOC match' : 'Retro-hunt: new threat intel');
  const [description, setDescription] = useState(
    iocPreset ? 'Indicators added by a feed refresh or IOC list publish, matched against the last 5 days of logs.' : '',
  );
  const [severity, setSeverity] = useState<'critical' | 'high' | 'medium' | 'low'>('high');
  const [mode, setMode] = useState<'live' | 'alerting'>('live');
  const [cron, setCron] = useState(iocPreset ? '*/15 * * * *' : '*/30 * * * *');
  const [feeds, setFeeds] = useState<string[]>([]);
  const [artifactTypes, setArtifactTypes] = useState<string[]>([]);
  const [lookbackDays, setLookbackDays] = useState(DEFAULT_LOOKBACK_DAYS);
  const [maxIndicators, setMaxIndicators] = useState(DEFAULT_MAX_INDICATORS);

  // --- data ---
  const {
    data: availableFeeds = [],
    isPending: feedsPending,
    error: feedsError,
  } = useQuery({
    queryKey: ['retro-hunt-feeds'],
    queryFn: () => api.listRetroHuntFeeds(),
  });

  const { data: rule, error: ruleError } = useQuery({
    queryKey: ['detection', id],
    queryFn: () => api.getDetection(id!),
    enabled: !isNew,
  });

  const { data: view, isLoading: viewLoading, error: viewError } = useQuery({
    queryKey: ['retro-hunt', id],
    queryFn: () => api.getRetroHunt(id!),
    enabled: !isNew,
  });

  const { data: runs = [], error: runsError } = useQuery({
    queryKey: ['retro-hunt-runs', id],
    queryFn: () => api.listRetroHuntRuns(id!),
    enabled: !isNew,
    refetchInterval: 30_000,
  });

  // Hydrate the config form once the existing rule's config arrives.
  useEffect(() => {
    if (view?.config) {
      setFeeds(view.config.feeds);
      setArtifactTypes(view.config.artifact_types);
      setLookbackDays(view.config.lookback_days);
      setMaxIndicators(view.config.max_indicators_per_run);
    }
  }, [view?.config]);

  const createMut = useMutation({
    mutationFn: () =>
      api.createRetroHunt({
        name,
        description: description || undefined,
        severity,
        mode,
        schedule_cron: cron,
        feeds,
        artifact_types: artifactTypes,
        lookback_days: lookbackDays,
        max_indicators_per_run: maxIndicators,
        // NAN-4169: retro hits are tagged so the alert queue can filter them.
        tags: ['retro'],
      }),
    onSuccess: (created) => {
      toast({ title: 'Retro-hunt rule created', description: created.name });
      queryClient.invalidateQueries({ queryKey: ['detections'] });
      navigate(`/rules/retro-hunt/${created.id}`);
    },
    onError: (e: Error) =>
      toast({ title: 'Could not create rule', description: e.message, variant: 'destructive' }),
  });

  const saveMut = useMutation({
    mutationFn: () =>
      api.updateRetroHunt(id!, {
        feeds,
        artifact_types: artifactTypes,
        lookback_days: lookbackDays,
        max_indicators_per_run: maxIndicators,
      }),
    onSuccess: () => {
      toast({ title: 'Config saved' });
      queryClient.invalidateQueries({ queryKey: ['retro-hunt', id] });
    },
    onError: (e: Error) =>
      toast({ title: 'Could not save config', description: e.message, variant: 'destructive' }),
  });

  const toggle = (list: string[], set: (v: string[]) => void) => (value: string) =>
    set(list.includes(value) ? list.filter((v) => v !== value) : [...list, value]);

  const totals = useMemo(() => {
    return runs.reduce(
      (acc, r) => ({
        hunted: acc.hunted + r.indicators_hunted,
        hits: acc.hits + r.hits,
      }),
      { hunted: 0, hits: 0 },
    );
  }, [runs]);

  const lookbackInvalid = lookbackDays < 1 || lookbackDays > MAX_LOOKBACK_DAYS;
  const capInvalid = maxIndicators < 1 || maxIndicators > MAX_MAX_INDICATORS;
  const isDirty = useMemo(() => {
    if (isNew) return true;
    if (!view?.config) return false;
    return (
      lookbackDays !== view.config.lookback_days ||
      maxIndicators !== view.config.max_indicators_per_run ||
      JSON.stringify(feeds) !== JSON.stringify(view.config.feeds) ||
      JSON.stringify(artifactTypes) !== JSON.stringify(view.config.artifact_types)
    );
  }, [isNew, view?.config, lookbackDays, maxIndicators, feeds, artifactTypes]);
  const canSubmit = name.trim().length > 0 && !lookbackInvalid && !capInvalid;

  // NAN-6140: a failed load of the rule or its retro-hunt state is said.
  const loadError = ruleError ?? viewError;

  usePivtPage({
    icon: 'Search',
    getContext: () => ({
      pageKey: 'retro-hunt',
      title: isNew ? 'New Retro Hunt' : `Retro Hunt · ${rule?.name ?? name}`,
      entity: !isNew && id ? { kind: 'retro_hunt', id, name: rule?.name ?? name } : undefined,
      facts: [
        { label: 'mode', value: isNew ? `new (${mode})` : (rule?.mode ?? mode) },
        { label: 'lookback', value: `${lookbackDays}d` },
        { label: 'feeds', value: feeds.length > 0 ? feeds.slice(0, 4).join(', ') : 'all feeds' },
        ...(!isNew ? [{ label: 'runs', value: `${runs.length} runs · ${totals.hits} hits` }] : []),
      ],
      data: {
        is_new: isNew,
        rule_id: id ?? null,
        name: rule?.name ?? name,
        severity: rule?.severity ?? severity,
        mode: rule?.mode ?? mode,
        lookback_days: lookbackDays,
        max_indicators: maxIndicators,
        feeds: feeds.slice(0, 15),
        artifact_types: artifactTypes,
        totals,
        recent_runs: runs.slice(0, 10).map((r) => ({
          id: r.id,
          status: r.status,
          indicators_hunted: r.indicators_hunted,
          hits: r.hits,
          started_at: r.started_at,
        })),
      },
    }),
    suggestions: isNew
      ? ['What lookback window and indicator cap should I choose?']
      : ['Explain these retro hunt results', 'Which runs had hits or errors?'],
  });

  return (
    <div className="flex w-full flex-col gap-5 px-6 pt-5 pb-6">
      {loadError && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-md border border-destructive/40 px-3 py-2 text-[12px] text-destructive"
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
          Could not load this retro-hunt: {errorMessage(loadError)}
        </div>
      )}
      {/* Header */}
      <PageHeader
        title={isNew ? <>New <Term id="retro-hunt">retro-hunt</Term></> : rule?.name || 'Retro-hunt'}
        description={
          isNew
            ? 'Automatically search historical logs whenever new indicators arrive in a watched IOC list.'
            : 'Review historical sweep results and update this automated retro-hunt configuration.'
        }
        meta={
          !isNew ? (
            <MetaRow
              items={[
                view?.state?.last_run_at ? (
                  <span key="last-run">Last run <span className="ml-1 font-mono">{formatUTC(view.state.last_run_at)}</span></span>
                ) : null,
                <span key="hunted">{totals.hunted} indicators hunted</span>,
                <span key="hits" className="text-foreground">{totals.hits} hits</span>,
              ]}
            />
          ) : undefined
        }
        actions={
          <>
            {!isNew && (
              <Link
                to={`/rules/${id}/matches`}
                className="h-8 px-3 rounded-md border border-border text-[12px] text-foreground hover:bg-foreground/5 flex items-center gap-1.5"
              >
                <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={2} />
                View hits
              </Link>
            )}
            <span
              className="inline-flex"
              title={
                !isNew && !isDirty
                  ? view?.config
                    ? 'All changes saved'
                    : viewError
                      ? 'Configuration failed to load'
                      : 'Loading configuration…'
                  : undefined
              }
            >
              <button
                type="button"
                disabled={!canSubmit || (!isNew && !isDirty) || createMut.isPending || saveMut.isPending}
                onClick={() => (isNew ? createMut.mutate() : saveMut.mutate())}
                className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[12px] font-medium disabled:opacity-50"
              >
                {isNew
                  ? createMut.isPending
                    ? 'Creating…'
                    : 'Create rule'
                  : saveMut.isPending
                    ? 'Saving…'
                    : !isDirty && view?.config
                      ? 'Saved'
                      : 'Save config'}
              </button>
            </span>
          </>
        }
      />

      {/* Config */}
      <div className="border-t border-border">
        {isNew && (
          <>
            <Field label="Name">
              <input
                data-testid="retro-hunt-name"
                aria-label="Name"
                className={inputCls}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Retro-hunt: new threat intel"
              />
            </Field>
            <Field label="Description" hint="Optional">
              <input
                data-testid="retro-hunt-description"
                aria-label="Description"
                className={inputCls}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </Field>
            <Field label="Severity">
              <Select value={severity} onValueChange={(v) => setSeverity(v as typeof severity)}>
                <SelectTrigger data-testid="retro-hunt-severity" aria-label="Severity" className="h-8 text-[12px] shadow-none">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field
              label="Mode"
              hint="Live records hits but raises no alerts. Each indicator is hunted only once, so pick Alerting now if you want alerts for the indicators already waiting."
            >
              <Select value={mode} onValueChange={(v) => setMode(v as typeof mode)}>
                <SelectTrigger data-testid="retro-hunt-mode" aria-label="Mode" className="h-8 text-[12px] shadow-none">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="live">Live (no alerts)</SelectItem>
                  <SelectItem value="alerting">Alerting</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field label="Schedule" hint="A cron expression. Retro hunts don't need to run often.">
              <input
                data-testid="retro-hunt-schedule"
                aria-label="Schedule"
                className={`${inputCls} font-mono`}
                value={cron}
                onChange={(e) => setCron(e.target.value)}
              />
            </Field>
          </>
        )}

        <Field label="Feeds" hint="Which threat intel feeds to watch. Pick none to watch them all.">
          <ChipMulti
            options={availableFeeds}
            selected={feeds}
            onToggle={toggle(feeds, setFeeds)}
            allLabel="all feeds"
            loading={feedsPending}
            loadingLabel="Loading feeds…"
            emptyLabel="No feeds have synced yet."
            error={feedsError ? `Could not load feeds: ${errorMessage(feedsError)}` : null}
          />
        </Field>

        <Field label="Artifact types" hint="Which kinds of indicators to hunt, such as IPs or hashes. Pick none for all.">
          <ChipMulti
            options={[...ARTIFACT_TYPES]}
            selected={artifactTypes}
            onToggle={toggle(artifactTypes, setArtifactTypes)}
            allLabel="all types"
          />
        </Field>

        <Field label={<Term id="rule-lookback">Lookback</Term>} hint={`How far back in your logs to search, up to ${MAX_LOOKBACK_DAYS} days. Logs older than your retention period can't be searched.`}>
          <div className="flex items-center gap-2">
            <input
              data-testid="retro-hunt-lookback"
              aria-label="Lookback days"
              type="number"
              min={1}
              max={MAX_LOOKBACK_DAYS}
              className={`${inputCls} font-mono w-[110px]`}
              value={lookbackDays}
              onChange={(e) => setLookbackDays(Number(e.target.value))}
            />
            <span className="text-[11px] text-muted-foreground">days</span>
            {lookbackInvalid && (
              <span className="text-[11px] text-destructive">1–{MAX_LOOKBACK_DAYS}</span>
            )}
          </div>
        </Field>

        <Field
          label="Max indicators / run"
          hint="A limit to keep each run cheap. Extra indicators wait for the next run; none are dropped."
        >
          <div className="flex items-center gap-2">
            <input
              data-testid="retro-hunt-max-indicators"
              aria-label="Max indicators per run"
              type="number"
              min={1}
              max={MAX_MAX_INDICATORS}
              className={`${inputCls} font-mono w-[110px]`}
              value={maxIndicators}
              onChange={(e) => setMaxIndicators(Number(e.target.value))}
            />
            {capInvalid && (
              <span className="text-[11px] text-destructive">1–{MAX_MAX_INDICATORS}</span>
            )}
          </div>
        </Field>
      </div>

      {/* Run history */}
      {!isNew && (
        <section>
          <div className="mb-2 flex flex-wrap items-baseline gap-x-4 gap-y-1">
            <h2 className="text-[12.5px] font-semibold leading-5 text-foreground">Run history</h2>
            <div className="text-[11px] text-muted-foreground">
              <Term id="retro-watermark">Watermark</Term>:{' '}
              <span className="font-mono">
                {view?.state?.watermark
                  ? formatUTC(view.state.watermark)
                  : 'not set (first run pending)'}
              </span>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="text-[11.5px] text-muted-foreground border-b border-border">
                  <th className="text-left font-medium pr-3 py-1.5">Started</th>
                  <th className="text-left font-medium px-3 py-1.5">Status</th>
                  <th className="text-right font-medium px-3 py-1.5">Considered</th>
                  <th className="text-right font-medium px-3 py-1.5">Hunted</th>
                  <th className="text-right font-medium px-3 py-1.5">Hits</th>
                  <th className="text-left font-medium px-3 py-1.5">Truncated</th>
                </tr>
              </thead>
              <tbody>
                {viewLoading && (
                  <tr>
                    <td colSpan={6} className=" py-4 text-muted-foreground text-[12px]">
                      Loading…
                    </td>
                  </tr>
                )}
                {runsError && (
                  <tr>
                    <td colSpan={6} role="alert" className=" py-4 text-destructive text-[12px]">
                      Could not load runs: {errorMessage(runsError)}
                    </td>
                  </tr>
                )}
                {!viewLoading && !runsError && runs.length === 0 && (
                  <tr>
                    <td colSpan={6} className=" py-4 text-muted-foreground text-[12px]">
                      No runs yet. The rule runs on its schedule ({rule?.schedule_cron || 'cron'}).
                    </td>
                  </tr>
                )}
                {runs.map((run: RetroHuntRun) => (
                  <tr key={run.id} className="border-b border-border/60 last:border-b-0 h-[26px]">
                    <td className="pr-3 py-1 font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                      {formatUTC(run.started_at)}
                    </td>
                    <td className="px-3 py-1">
                      <span
                        className={
                          run.status === 'error'
                            ? 'text-destructive'
                            : run.status === 'running'
                              ? 'text-muted-foreground'
                              : 'text-foreground'
                        }
                        title={run.error || undefined}
                      >
                        {run.status}
                      </span>
                    </td>
                    <td className="px-3 py-1 text-right font-mono text-[11px]">
                      {run.candidates_considered}
                    </td>
                    <td className="px-3 py-1 text-right font-mono text-[11px]">
                      {run.indicators_hunted}
                    </td>
                    <td
                      className={`px-3 py-1 text-right font-mono text-[11px] ${
                        run.hits > 0 ? 'text-foreground font-medium' : 'text-muted-foreground'
                      }`}
                    >
                      {run.hits}
                    </td>
                    <td className="px-3 py-1">
                      {run.truncated ? (
                        <span
                          className="inline-flex items-center gap-1 text-warning"
                          title={`Hit the per-run limit. ${run.overflow_remaining} indicator(s) wait for the next run.`}
                        >
                          <AlertTriangle className="w-3 h-3" strokeWidth={1.5} />
                          <span className="font-mono text-[11px]">
                            +{run.overflow_remaining} carried
                          </span>
                        </span>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

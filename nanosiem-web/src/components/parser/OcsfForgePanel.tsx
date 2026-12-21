// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Autonomous OCSF 1.10.0 Parser Forge panel (NAN-6028 / NAN-6098).
 *
 * Surfaces `/api/parsers/forge/*`:
 * - Active synthesis backend (meloD-routed provider/model or offline deterministic fallback;
 *   zero hardcoded LLM names).
 * - Quarantined fingerprints with 1-click Load or Forge directly into the workbench.
 * - Multiline-safe sample intake (NDJSON, pretty-printed JSON, XML `<Event>`, stack traces).
 * - Direct Draft Promotion (`POST /api/parsers/forge/promote`) when a validated/edited `yamlDraft`
 *   exists (zero redundant LLM cost, preserves operator edits).
 * - `DriftPolicy`-aware schema-drift telemetry with 1-click golden-regression-gated Repair & Promote.
 * - Postgres-backed Forged Parser Registry controls: Revisions drawer (`DetailSheet`), Rollback,
 *   Disable/Enable toggle, and Delete (`ConfirmDialog`).
 */

import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FlaskConical,
  Hammer,
  History,
  Layers,
  PauseCircle,
  Pencil,
  PlayCircle,
  RefreshCw,
  Rocket,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Wrench,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { EasyModeParserEditor, buildStarterIr, sanitizeIrForCompile } from './EasyModeParserEditor';
import { ForgeAgentBundleSheet } from './ForgeAgentBundleSheet';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Input } from '@/components/ui/input';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import { useAirGap } from '@/hooks/use-air-gap';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import {
  formatForgeProviderSummary,
  type ForgeCompileIrPreview,
  type ForgeDetectedFormat,
  type ForgeParserIr,
  type ForgeProfileResponse,
  type ForgePromoteResponse,
  type ForgeRepairResponse,
  type ForgeRevisionItem,
  type ForgeSynthResponse,
  type ForgeValidateResponse,
  type ForgeVerificationReport,
  type QuarantinedFingerprintEntry,
} from '@/lib/api/parsers-forge';
import { cn } from '@/lib/utils';
import {
  DEFAULT_DRIFT_POLICY,
  effectiveDriftRatio,
  isDrifted,
  parseSampleLines,
} from './forge-utils';

const FORGE_STATUS_KEY = ['parsers-forge-status'] as const;
const FORGE_PROFILES_KEY = ['parsers-forge-profiles'] as const;

function formatDetectedFormat(fmt: ForgeDetectedFormat): string {
  if (typeof fmt === 'string') return fmt;
  if ('headers' in fmt && Array.isArray(fmt.headers)) {
    return `${fmt.kind} (${fmt.headers.length} cols)`;
  }
  return fmt.kind;
}

function pct(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0.0%';
  return `${(ratio * 100).toFixed(1)}%`;
}

function formatEpochMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  try {
    return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return '—';
  }
}

function formatIsoTimestamp(iso?: string | null): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return iso;
  }
}

function GatePill({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 px-1.5 py-0.5 rounded border font-mono text-[10px] tabular-nums',
        ok
          ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25'
          : 'bg-destructive/10 text-destructive border-destructive/30',
      )}
    >
      {ok ? (
        <CheckCircle2 className="w-3 h-3 shrink-0" strokeWidth={1.5} />
      ) : (
        <AlertTriangle className="w-3 h-3 shrink-0" strokeWidth={1.5} />
      )}
      {label}
    </span>
  );
}

function VerificationStrip({ report }: { report: ForgeVerificationReport }) {
  return (
    <div className="space-y-2 rounded-md border border-border bg-background/60 p-2.5" data-testid="forge-verification-strip">
      <div className="flex flex-wrap items-center gap-1.5">
        <span
          className={cn(
            'font-mono text-[10px] font-semibold uppercase tracking-[0.08em] px-1.5 py-0.5 rounded border',
            report.passed
              ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25'
              : 'bg-destructive/10 text-destructive border-destructive/30',
          )}
        >
          {report.passed ? '5-Gate Pass' : '5-Gate Failed'}
        </span>
        <GatePill label="G1 Compile" ok={report.gate1_compile_ok} />
        <GatePill label="G2 Runtime" ok={report.gate2_runtime_ok} />
        <GatePill label="G3 Contract" ok={report.gate3_contract_ok} />
        <GatePill label="G4 Linter" ok={report.gate4_linter_ok} />
        <GatePill label="G5 Coverage" ok={report.gate5_coverage_ok} />
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-muted-foreground tabular-nums">
        <span>
          parsed <strong className="text-foreground">{report.samples_parsed_ok}/{report.samples_tested}</strong>
        </span>
        <span>
          entity coverage <strong className="text-foreground">{pct(report.entity_coverage_score)}</strong>
        </span>
        <span>
          unmapped <strong className="text-foreground">{pct(report.unmapped_ratio)}</strong>
        </span>
        <span>
          compile <strong className="text-foreground">{report.compile_us} µs</strong>
        </span>
      </div>
      {report.errors.length > 0 && (
        <ul className="space-y-1 pt-1 border-t border-border/60">
          {report.errors.map((err, i) => (
            <li key={`${err.code}-${i}`} className="font-mono text-[10.5px] text-destructive leading-snug">
              [{err.gate} · {err.code}] {err.attribute_path ? `${err.attribute_path}: ` : ''}
              {err.message}
              {err.suggestion ? ` — ${err.suggestion}` : ''}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

interface UnifiedParserRow {
  parserName: string;
  sourceType: string;
  revision: number;
  status: 'active' | 'disabled' | string;
  backendOrActor: string;
  fingerprints: string[];
  updatedLabel: string;
  lastDriftBlockedReason?: string | null;
  persistedInPg: boolean;
}

export interface OcsfForgePanelProps {
  /** Pre-fill the source hint (e.g., from a Log Source detail page). */
  initialSourceHint?: string;
  /** Optional initial raw log sample lines. */
  initialSamples?: string[];
}

export function OcsfForgePanel({ initialSourceHint, initialSamples }: OcsfForgePanelProps = {}) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const airGap = useAirGap();
  const queryClient = useQueryClient();

  const canCreate = hasPermission('parsers:create');
  const canEdit = hasPermission('parsers:edit');

  const [samplesText, setSamplesText] = useState(() => (initialSamples?.length ? initialSamples.join('\n') : ''));
  const [sourceHint, setSourceHint] = useState(() => initialSourceHint ?? '');
  const [fingerprint, setFingerprint] = useState('');
  const [synthMode, setSynthMode] = useState<'auto' | 'offline'>('auto');
  const [yamlDraft, setYamlDraft] = useState('');

  // Easy Mode declarative IR editor state
  const [irDraft, setIrDraft] = useState<ForgeParserIr | null>(null);
  const [recipeYamlDraft, setRecipeYamlDraft] = useState('');
  const [compiledVrl, setCompiledVrl] = useState('');
  const [easyAutoNormalize, setEasyAutoNormalize] = useState(true);
  const [compileVerification, setCompileVerification] = useState<ForgeVerificationReport | null>(null);
  const [compilePreviews, setCompilePreviews] = useState<ForgeCompileIrPreview[]>([]);
  const [compileError, setCompileError] = useState<string | null>(null);
  const [easyDirty, setEasyDirty] = useState(false);
  const [easyEditorKey, setEasyEditorKey] = useState(0);
  const [loadingEditParser, setLoadingEditParser] = useState<string | null>(null);

  const [profileResult, setProfileResult] = useState<ForgeProfileResponse | null>(null);
  const [synthResult, setSynthResult] = useState<ForgeSynthResponse | null>(null);
  const [promoteResult, setPromoteResult] = useState<ForgePromoteResponse | null>(null);
  const [validateResult, setValidateResult] = useState<ForgeValidateResponse | null>(null);
  const [repairResult, setRepairResult] = useState<ForgeRepairResponse | null>(null);
  const [repairingParser, setRepairingParser] = useState<string | null>(null);

  // Parser management drawer & destructive confirmation state
  const [revisionsParser, setRevisionsParser] = useState<string | null>(null);
  const [expandedRevision, setExpandedRevision] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [togglingParser, setTogglingParser] = useState<string | null>(null);
  const [agentBundleOpen, setAgentBundleOpen] = useState(false);
  const [profilesOpen, setProfilesOpen] = useState(false);
  const [profilesSyncUrl, setProfilesSyncUrl] = useState('');

  const statusQuery = useQuery({
    queryKey: FORGE_STATUS_KEY,
    queryFn: () => api.parsersForge.status(),
    staleTime: 15_000,
  });

  const profilesQuery = useQuery({
    queryKey: FORGE_PROFILES_KEY,
    queryFn: () => api.parsersForge.listProfiles(),
    enabled: profilesOpen,
    staleTime: 15_000,
  });

  const syncProfilesMutation = useMutation({
    mutationFn: (opts: { localOnly: boolean }) =>
      api.parsersForge.syncProfiles(
        opts.localOnly
          ? { local_only: true }
          : {
              url:
                profilesSyncUrl.trim() ||
                profilesQuery.data?.default_sync_url ||
                null,
              local_only: false,
            },
      ),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: FORGE_PROFILES_KEY });
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      toast({
        title: res.mode === 'remote_sync' ? 'Forge profiles synced' : 'Forge profiles reloaded',
        description: `${res.total} active profile${res.total === 1 ? '' : 's'} (${res.revision})${
          res.synced_nodes.length > 0 ? ` · ${res.synced_nodes.length} ingest node(s) updated` : ''
        }.`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Forge profiles sync failed', description: err.message, variant: 'destructive' });
    },
  });

  const revisionsQuery = useQuery({
    queryKey: ['parsers-forge-revisions', revisionsParser],
    queryFn: () => api.parsersForge.revisions(revisionsParser!),
    enabled: revisionsParser !== null,
  });

  const samples = useMemo(() => parseSampleLines(samplesText), [samplesText]);
  const hasYamlDraft = yamlDraft.trim().length > 0;
  const profiledFieldPaths = useMemo(() => {
    const out = new Set<string>();
    for (const cluster of profileResult?.profile.sub_clusters ?? []) {
      for (const path of Object.keys(cluster.fields ?? {})) {
        out.add(path);
      }
    }
    return Array.from(out).sort();
  }, [profileResult]);

  const compileIrMutation = useMutation({
    mutationFn: (opts: {
      ir?: ForgeParserIr;
      recipeYaml?: string;
      autoNormalize?: boolean;
      overrideSamples?: string[];
    }) =>
      api.parsersForge.compileIr({
        ...(opts.recipeYaml !== undefined
          ? { recipe_yaml: opts.recipeYaml }
          : {
              ir: (opts.ir ?? irDraft)
                ? sanitizeIrForCompile((opts.ir ?? irDraft)!)
                : undefined,
            }),
        samples: opts.overrideSamples ?? samples,
        ocsf_auto_normalize: opts.autoNormalize ?? easyAutoNormalize,
      }),
    onSuccess: (res) => {
      setIrDraft(res.ir);
      setRecipeYamlDraft(res.recipe_yaml);
      setCompiledVrl(res.parser_vrl);
      setYamlDraft(res.parser_yaml);
      setEasyAutoNormalize(res.ocsf_auto_normalize);
      setCompileVerification(res.verification);
      setCompilePreviews(res.previews);
      setCompileError(null);
      setEasyDirty(false);
      setValidateResult(null);
      setPromoteResult(null);
    },
    onError: (err: Error) => {
      setCompileError(err.message);
      toast({
        title: 'Easy Mode compile failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const profileMutation = useMutation({
    mutationFn: () => api.parsersForge.profile({ samples }),
    onSuccess: (res) => {
      setProfileResult(res);
      toast({
        title: 'Feed profiled',
        description: `Detected ${formatDetectedFormat(res.profile.format)} (${res.profile.total_samples} samples).`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Profile failed', description: err.message, variant: 'destructive' });
    },
  });

  const synthMutation = useMutation({
    mutationFn: ({
      promote,
      overrideSamples,
      overrideSourceHint,
      overrideFingerprint,
    }: {
      promote: boolean;
      overrideSamples?: string[];
      overrideSourceHint?: string | null;
      overrideFingerprint?: string | null;
    }) =>
      api.parsersForge.synth({
        samples: overrideSamples ?? samples,
        source_hint:
          overrideSourceHint !== undefined
            ? overrideSourceHint
            : sourceHint.trim() || null,
        fingerprint:
          overrideFingerprint !== undefined
            ? overrideFingerprint
            : fingerprint.trim() || null,
        promote,
        provider: synthMode === 'offline' ? 'offline' : null,
      }),
    onSuccess: (res, vars) => {
      setSynthResult(res);
      setPromoteResult(null);
      setYamlDraft(res.parser_yaml);
      setValidateResult(null);
      if (res.ir) {
        setIrDraft(res.ir);
        setRecipeYamlDraft(res.recipe_yaml ?? '');
        setCompiledVrl(res.parser_vrl);
        setCompileVerification(res.verification);
        setCompilePreviews([]);
        setCompileError(null);
        setEasyDirty(false);
        setEasyEditorKey((k) => k + 1);
      }
      if (vars.promote && res.promoted) {
        void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
        const failedCount = res.failed_nodes?.length ?? 0;
        toast({
          title: `Promoted ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
          description:
            failedCount > 0
              ? `Persisted in Postgres; ${res.synced_nodes?.length ?? 0} node(s) synced, ${failedCount} pending reconcile.`
              : `Live ArcSwap hot-swap complete in ${res.hotswap_us} µs (gen ${res.generation ?? '—'}).`,
          variant: failedCount > 0 ? 'destructive' : 'default',
        });
      } else if (vars.promote && !res.promoted) {
        toast({
          title: 'Promotion blocked by 5-Gate check',
          description: res.rejection_reason || 'Review gate diagnostics before promoting.',
          variant: 'destructive',
        });
      } else {
        toast({
          title: res.verification.passed ? `Forged ${res.parser_name}` : `Draft forged (${res.parser_name})`,
          description: res.verification.passed
            ? `Passed all 5 Gates via ${res.backend_used} in ${res.rounds_used} round(s).`
            : res.rejection_reason || 'One or more verification gates failed.',
          variant: res.verification.passed ? 'default' : 'destructive',
        });
      }
    },
    onError: (err: Error) => {
      toast({ title: 'Forge synthesis failed', description: err.message, variant: 'destructive' });
    },
  });

  const promoteDraftMutation = useMutation({
    mutationFn: () =>
      api.parsersForge.promote({
        yaml: yamlDraft,
        source_hint: sourceHint.trim() || null,
        fingerprint: fingerprint.trim() || null,
        samples: samples.length > 0 ? samples : undefined,
      }),
    onSuccess: (res) => {
      setPromoteResult(res);
      if (res.promoted) {
        void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
        if (revisionsParser === res.parser_name) {
          void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
        }
        const failedCount = res.failed_nodes?.length ?? 0;
        toast({
          title: `Promoted ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
          description:
            failedCount > 0
              ? `Persisted in Postgres without LLM re-run; ${res.synced_nodes?.length ?? 0} node(s) synced, ${failedCount} failed.`
              : `Direct 5-Gate promote complete in ${res.hotswap_us} µs (gen ${res.generation ?? '—'}).`,
          variant: failedCount > 0 ? 'destructive' : 'default',
        });
      } else {
        toast({
          title: 'Direct promotion blocked by 5-Gate check',
          description: res.rejection_reason || 'Fix verification or golden errors before promoting.',
          variant: 'destructive',
        });
      }
    },
    onError: (err: Error) => {
      toast({ title: 'Direct promote failed', description: err.message, variant: 'destructive' });
    },
  });

  const validateMutation = useMutation({
    mutationFn: () =>
      api.parsersForge.validate({
        parser_yaml: yamlDraft,
        samples: samples.length > 0 ? samples : undefined,
      }),
    onSuccess: (res) => {
      setValidateResult(res);
      toast({
        title: res.passed ? `Validated ${res.parser_name}` : `Validation failed (${res.parser_name})`,
        description: `Goldens ${res.golden_passed}/${res.golden_total} · OCSF ${res.ocsf_version}`,
        variant: res.passed ? 'default' : 'destructive',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Validation error', description: err.message, variant: 'destructive' });
    },
  });

  const repairMutation = useMutation({
    mutationFn: ({
      parserName,
      driftedSamples,
      promote,
    }: {
      parserName: string;
      driftedSamples: string[];
      promote: boolean;
    }) => {
      setRepairingParser(parserName);
      return api.parsersForge.repair({
        parser_name: parserName,
        drifted_samples: driftedSamples,
        promote,
        provider: synthMode === 'offline' ? 'offline' : null,
      });
    },
    onSuccess: (res) => {
      setRepairResult(res);
      if (res.repaired_yaml) {
        setYamlDraft(res.repaired_yaml);
      }
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      toast({
        title: res.promoted_v2
          ? `Repaired & promoted ${res.parser_name}${res.revision ? ` (v${res.revision})` : ' v2'}`
          : res.promotion_allowed
            ? `Drift repair ready (${res.parser_name})`
            : `Repair blocked — v1 kept live`,
        description:
          res.blocked_reason ||
          `Goldens ${res.golden_passed}/${res.golden_total}${res.promoted_v2 ? ` · hot-swap ${res.hotswap_us} µs` : ''}`,
        variant: res.promotion_allowed ? 'default' : 'destructive',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Drift repair failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => {
      setRepairingParser(null);
    },
  });

  const rollbackMutation = useMutation({
    mutationFn: ({ parserName, revision }: { parserName: string; revision: number }) =>
      api.parsersForge.rollback(parserName, { revision }),
    onSuccess: (res) => {
      if (res.parser_yaml) {
        setYamlDraft(res.parser_yaml);
      }
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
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

  const statusToggleMutation = useMutation({
    mutationFn: ({ parserName, nextStatus }: { parserName: string; nextStatus: 'active' | 'disabled' }) => {
      setTogglingParser(parserName);
      return api.parsersForge.updateStatus(parserName, { status: nextStatus });
    },
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      if (revisionsParser === res.parser_name) {
        void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
      }
      toast({
        title: `${res.parser_name} ${res.status === 'disabled' ? 'disabled' : 'enabled'}`,
        description:
          res.failed_nodes && res.failed_nodes.length > 0
            ? `Updated in Postgres; ${res.failed_nodes.length} ingest node(s) pending sync.`
            : `Updated in Postgres and synced to ${res.synced_nodes?.length ?? 0} ingest node(s).`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Status update failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => {
      setTogglingParser(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (parserName: string) => api.parsersForge.deleteParser(parserName),
    onSuccess: (res) => {
      setDeleteTarget(null);
      if (revisionsParser === res.parser_name) {
        void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
      }
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      toast({
        title: `Deleted ${res.parser_name}`,
        description: res.archived_revision
          ? `Archived final revision v${res.archived_revision} and removed active parser.`
          : 'Active parser removed from registry.',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Delete failed', description: err.message, variant: 'destructive' });
    },
  });

  const status = statusQuery.data;
  const driftPolicy = status?.drift_policy ?? DEFAULT_DRIFT_POLICY;
  const providerSummary = status ? formatForgeProviderSummary(status) : null;
  const driftedSnapshots = useMemo(
    () => (status?.drift_telemetry ?? []).filter((d) => isDrifted(d, driftPolicy)),
    [status?.drift_telemetry, driftPolicy],
  );
  const quarantinedEntries: QuarantinedFingerprintEntry[] = status?.quarantined_entries ?? [];

  // Merge Postgres `persisted_parsers` with live `auto_forged_parsers` so disabled or
  // newly-reconciled parsers remain visible and manageable even across pod restarts.
  const unifiedParsers: UnifiedParserRow[] = useMemo(() => {
    const byName = new Map<string, UnifiedParserRow>();
    for (const live of status?.auto_forged_parsers ?? []) {
      byName.set(live.parser_name, {
        parserName: live.parser_name,
        sourceType: live.source_type,
        revision: live.revision,
        status: live.status ?? 'active',
        backendOrActor: live.backend_used,
        fingerprints: live.fingerprints,
        updatedLabel: formatEpochMs(live.updated_at_ms),
        lastDriftBlockedReason: live.last_drift_blocked_reason,
        persistedInPg: false,
      });
    }
    for (const pg of status?.persisted_parsers ?? []) {
      const name = pg.name || pg.parser_name || '';
      if (!name) continue;
      const existing = byName.get(name);
      if (existing) {
        existing.revision = pg.current_revision;
        existing.status = pg.status;
        existing.persistedInPg = true;
        if (pg.fingerprint && !existing.fingerprints.includes(pg.fingerprint)) {
          existing.fingerprints = [...existing.fingerprints, pg.fingerprint];
        }
        if (pg.updated_at) {
          existing.updatedLabel = formatIsoTimestamp(pg.updated_at);
        }
      } else {
        byName.set(name, {
          parserName: name,
          sourceType: pg.source_hint || name.replace(/_ocsf$/, ''),
          revision: pg.current_revision,
          status: pg.status,
          backendOrActor: pg.updated_by ? `pg (${pg.updated_by.slice(0, 8)})` : 'postgres',
          fingerprints: pg.fingerprint ? [pg.fingerprint] : [],
          updatedLabel: formatIsoTimestamp(pg.updated_at),
          persistedInPg: true,
        });
      }
    }
    return Array.from(byName.values());
  }, [status?.auto_forged_parsers, status?.persisted_parsers]);

  const loadQuarantinedEntry = (entry: QuarantinedFingerprintEntry) => {
    setFingerprint(entry.fingerprint);
    setSourceHint(entry.source_hint ?? '');
    setSamplesText(entry.sample_lines && entry.sample_lines.length > 0 ? entry.sample_lines.join('\n') : '');
    setYamlDraft('');
    setIrDraft(null);
    setRecipeYamlDraft('');
    setCompiledVrl('');
    setCompileVerification(null);
    setCompilePreviews([]);
    setCompileError(null);
    setEasyDirty(false);
    setPromoteResult(null);
    setValidateResult(null);
    setSynthResult(null);
    setProfileResult(null);
  };

  const forgeQuarantinedEntry = (entry: QuarantinedFingerprintEntry) => {
    loadQuarantinedEntry(entry);
    const entrySamples = (entry.sample_lines ?? []).filter((s) => s.trim().length > 0);
    if (entrySamples.length === 0) {
      toast({
        title: 'No sample payloads available',
        description: `Fingerprint ${entry.fingerprint} has no buffered sample lines to forge.`,
        variant: 'destructive',
      });
      return;
    }
    synthMutation.mutate({
      promote: false,
      overrideSamples: entrySamples,
      overrideSourceHint: entry.source_hint ?? null,
      overrideFingerprint: entry.fingerprint,
    });
  };

  const isValidIrShape = (val: unknown): val is ForgeParserIr =>
    typeof val === 'object' &&
    val !== null &&
    typeof (val as ForgeParserIr).parser_name === 'string' &&
    typeof (val as ForgeParserIr).router === 'object' &&
    (val as ForgeParserIr).router !== null &&
    Array.isArray((val as ForgeParserIr).router.branches);

  const openNewEasyMode = () => {
    const starter = buildStarterIr({
      sourceHint,
      samples,
      profile: profileResult,
    });
    setIrDraft(starter);
    setCompileError(null);
    setEasyDirty(false);
    setEasyEditorKey((k) => k + 1);
    compileIrMutation.mutate({ ir: starter, autoNormalize: easyAutoNormalize });
  };

  const loadRevisionIntoEditor = (rev: ForgeRevisionItem) => {
    setYamlDraft(rev.yaml_body);
    setValidateResult(null);
    setPromoteResult(null);
    if (isValidIrShape(rev.ir_json)) {
      const loadedIr = rev.ir_json;
      setIrDraft(loadedIr);
      setCompileError(null);
      setEasyDirty(false);
      setEasyEditorKey((k) => k + 1);
      const goldenRaw = (loadedIr.golden_samples ?? []).map((g) => g.raw).filter(Boolean);
      if (samples.length === 0 && goldenRaw.length > 0) {
        setSamplesText(goldenRaw.join('\n'));
      }
      compileIrMutation.mutate({
        ir: loadedIr,
        autoNormalize: easyAutoNormalize,
        overrideSamples: samples.length > 0 ? samples : goldenRaw,
      });
      toast({
        title: `Loaded v${rev.revision} in Easy Mode`,
        description: 'Edit mappings visually or via Recipe YAML, then click Promote Draft.',
      });
    } else {
      setIrDraft(null);
      toast({
        title: `Loaded v${rev.revision} into editor`,
        description: 'Inspect, validate, or click Promote Draft directly without re-running an LLM.',
      });
    }
  };

  const editPersistedParser = async (parserName: string) => {
    setLoadingEditParser(parserName);
    try {
      const resp = await api.parsersForge.revisions(parserName);
      const latest = resp.revisions[0];
      if (!latest) {
        toast({
          title: `No saved revision for ${parserName}`,
          description: 'Promote a revision first or inspect it via the Revisions drawer.',
          variant: 'destructive',
        });
        return;
      }
      loadRevisionIntoEditor(latest);
    } catch (err) {
      toast({
        title: `Failed to load ${parserName}`,
        description: err instanceof Error ? err.message : 'Unable to fetch parser revisions.',
        variant: 'destructive',
      });
    } finally {
      setLoadingEditParser(null);
    }
  };

  const activeParserCount = unifiedParsers.filter((p) => p.status !== 'disabled').length;

  return (
    <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-5" data-testid="ocsf-forge-panel">
      {/* Header & Active Provider Strip */}
      <section className="rounded-md border border-border bg-card/40 p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <Hammer className="w-4 h-4 text-primary shrink-0" strokeWidth={1.5} />
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-[13.5px] font-semibold text-foreground">OCSF Forge · Auto-Parser &amp; Drift Repair</h2>
                {status && (
                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-border bg-background text-muted-foreground">
                    OCSF {status.ocsf_version}
                  </span>
                )}
              </div>
              <p className="text-[11.5px] text-muted-foreground mt-0.5">
                Synthesize, 5-Gate verify, hot-swap, and regression-repair <Term id="ocsf">OCSF</Term> parsers from quarantined fingerprints and live drift telemetry.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {providerSummary && (
              <div
                className={cn(
                  'inline-flex items-center gap-1.5 px-2 py-1 rounded border font-mono text-[10.5px]',
                  providerSummary.isOffline
                    ? 'border-border bg-background text-muted-foreground'
                    : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
                )}
                data-testid="forge-active-provider"
              >
                {providerSummary.isOffline ? (
                  <Cpu className="w-3 h-3 shrink-0" strokeWidth={1.5} />
                ) : (
                  <PivtIcon
                    className={cn(
                      'w-3 h-3 shrink-0',
                      (synthMutation.isPending || repairMutation.isPending) && 'animate-spin',
                    )}
                  />
                )}
                <span>{providerSummary.modeLabel}:</span>
                <strong className="font-semibold">{providerSummary.detail}</strong>
              </div>
            )}
            {status?.auto_heal && (
              <Link
                to="/settings/etch"
                data-testid="forge-auto-heal-badge"
                title={
                  status.auto_heal.effective_enabled
                    ? `nano/etch auto-heal is active (${status.auto_heal.heals_today}/${status.auto_heal.max_heals_per_day} today). Click to configure or disable in Settings.`
                    : 'nano/etch auto-heal is disabled. Click to enable in Settings.'
                }
                className={cn(
                  'inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[10.5px] font-mono transition-colors hover:opacity-90',
                  status.auto_heal.effective_enabled
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-border bg-muted/40 text-muted-foreground',
                )}
              >
                <span>Auto-heal:</span>
                <strong className="font-semibold">
                  {status.auto_heal.effective_enabled ? 'ON' : 'OFF'}
                </strong>
              </Link>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 text-[11px] font-mono"
              data-testid="forge-profiles-trigger"
              onClick={() => setProfilesOpen(true)}
            >
              <Layers className="w-3 h-3 mr-1" strokeWidth={1.5} />
              Profiles
              {typeof (profilesQuery.data?.total ?? status?.forge_profiles_loaded) === 'number' && (
                <span className="ml-1 text-muted-foreground tabular-nums">
                  ({profilesQuery.data?.total ?? status?.forge_profiles_loaded})
                </span>
              )}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 text-[11px] font-mono"
              onClick={() => void statusQuery.refetch()}
              disabled={statusQuery.isFetching}
            >
              <RefreshCw className={cn('w-3 h-3 mr-1', statusQuery.isFetching && 'animate-spin')} strokeWidth={1.5} />
              Refresh
            </Button>
          </div>
        </div>

        {statusQuery.isLoading && !status && (
          <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground py-2">
            <LoadingIcon className="w-3.5 h-3.5" />
            Loading Forge engine telemetry…
          </div>
        )}

        {statusQuery.error && (
          <div role="alert" className="rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive">
            {(statusQuery.error as Error).message || 'Failed to load OCSF Forge status.'}
          </div>
        )}

        {status && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1" data-testid="forge-kpi-grid">
            <div className="rounded border border-border bg-background/60 px-2.5 py-2">
              <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">Quarantined</div>
              <div className="font-mono text-[14px] font-semibold tabular-nums text-foreground mt-0.5">
                {status.quarantined_fingerprints.toLocaleString()}
                <span className="text-[10.5px] font-normal text-muted-foreground ml-1">fingerprints</span>
              </div>
              <div className="font-mono text-[10px] text-muted-foreground tabular-nums">
                {status.quarantined_events.toLocaleString()} events held
              </div>
            </div>
            <div className="rounded border border-border bg-background/60 px-2.5 py-2">
              <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">Auto-Forged</div>
              <div className="font-mono text-[14px] font-semibold tabular-nums text-foreground mt-0.5">
                {unifiedParsers.length.toLocaleString()}
              </div>
              <div className="font-mono text-[10px] text-muted-foreground tabular-nums">
                {status.total_parsers_loaded.toLocaleString()} total · gen {status.registry_generation}
              </div>
            </div>
            <div className="rounded border border-border bg-background/60 px-2.5 py-2">
              <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">Drift Alerts</div>
              <div
                className={cn(
                  'font-mono text-[14px] font-semibold tabular-nums mt-0.5',
                  driftedSnapshots.length > 0 ? 'text-amber-700 dark:text-amber-400' : 'text-emerald-700 dark:text-emerald-400',
                )}
              >
                {driftedSnapshots.length}
              </div>
              <div className="font-mono text-[10px] text-muted-foreground tabular-nums">
                {status.drift_telemetry.length} tracked parser{status.drift_telemetry.length === 1 ? '' : 's'}
              </div>
            </div>
            <div className="rounded border border-border bg-background/60 px-2.5 py-2">
              <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">Execution Mode</div>
              <div className="font-mono text-[13px] font-semibold text-foreground mt-0.5 truncate">
                {status.mode === 'in_process' ? 'In-process' : 'Live ingest proxy'}
              </div>
              <div className="font-mono text-[10px] text-muted-foreground truncate" title={status.auto_parsers_dir ?? undefined}>
                {status.ingest_nodes_configured && status.ingest_nodes_configured > 0
                  ? `${status.ingest_nodes_healthy ?? 0}/${status.ingest_nodes_configured} ingest nodes`
                  : status.fallback_model
                    ? `fallback: ${status.fallback_model}`
                    : status.auto_parsers_dir ?? 'stateless'}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Quarantined Fingerprints (live multi-node aggregated entries) */}
      {quarantinedEntries.length > 0 && (
        <section className="rounded-md border border-border bg-card/30 overflow-hidden" data-testid="forge-quarantine-table">
          <div className="px-3.5 py-2 border-b border-border flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-3.5 h-3.5 text-amber-700 dark:text-amber-400" strokeWidth={1.5} />
              <span className="text-[12px] font-medium text-foreground">Quarantined fingerprints</span>
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">{quarantinedEntries.length}</span>
            </div>
            <span className="font-mono text-[10px] text-muted-foreground">Load samples or 1-click Forge directly</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border bg-card/60 text-left font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="py-1.5 px-3 font-medium">Fingerprint</th>
                  <th className="py-1.5 px-3 font-medium">Tenant</th>
                  <th className="py-1.5 px-3 font-medium text-right">Events</th>
                  <th className="py-1.5 px-3 font-medium">Sample preview</th>
                  <th className="py-1.5 px-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {quarantinedEntries.map((entry) => (
                  <tr key={entry.fingerprint} className="border-b border-border/60 last:border-b-0 hover:bg-muted/20">
                    <td className="py-1.5 px-3 font-mono text-[11px] text-foreground">{entry.fingerprint}</td>
                    <td className="py-1.5 px-3 font-mono text-[11px] text-muted-foreground">{entry.tenant_id || 'default'}</td>
                    <td className="py-1.5 px-3 font-mono text-[11px] text-right">{entry.event_count.toLocaleString()}</td>
                    <td className="py-1.5 px-3 font-mono text-[10.5px] text-muted-foreground max-w-[320px] truncate">
                      {entry.sample_lines?.[0] ?? '—'}
                    </td>
                    <td className="py-1.5 px-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-6 text-[10.5px] font-mono"
                          onClick={() => loadQuarantinedEntry(entry)}
                        >
                          Load in Forge
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          className="h-6 text-[10.5px] font-mono"
                          aria-label={`Forge ${entry.fingerprint}`}
                          disabled={!canCreate || synthMutation.isPending || !(entry.sample_lines && entry.sample_lines.length > 0)}
                          title={!canCreate ? 'Requires parsers:create permission' : 'Load quarantined samples and synthesize draft parser'}
                          onClick={() => forgeQuarantinedEntry(entry)}
                        >
                          <Hammer className="w-3 h-3 mr-1" strokeWidth={1.5} />
                          Forge
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 1-Click Forge / Profile / Validate / Direct Promote Workbench */}
      <section className="rounded-md border border-border bg-card/30 p-3.5 space-y-3" data-testid="forge-workbench">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-3.5 h-3.5 text-cyan-400" strokeWidth={1.5} />
            <h3 className="text-[12.5px] font-medium text-foreground">Forge &amp; Validate Workbench</h3>
          </div>
          <div className="inline-flex items-center rounded border border-border overflow-hidden text-[10.5px] font-mono">
            <button
              type="button"
              onClick={() => setSynthMode('auto')}
              className={cn(
                'h-6 px-2.5',
                synthMode === 'auto' ? 'bg-primary/15 text-foreground font-medium' : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Active provider
            </button>
            <button
              type="button"
              onClick={() => setSynthMode('offline')}
              className={cn(
                'h-6 px-2.5 border-l border-border',
                synthMode === 'offline' ? 'bg-primary/15 text-foreground font-medium' : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Offline deterministic
            </button>
          </div>
        </div>

        <div className="grid gap-2.5 sm:grid-cols-2">
          <label className="space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Source hint (optional)</span>
            <Input
              aria-label="Source hint"
              value={sourceHint}
              onChange={(e) => setSourceHint(e.target.value)}
              placeholder="e.g. acme_firewall"
              className="h-7 font-mono text-[11.5px]"
            />
          </label>
          <label className="space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Quarantined fingerprint (optional)</span>
            <Input
              aria-label="Quarantined fingerprint"
              value={fingerprint}
              onChange={(e) => setFingerprint(e.target.value)}
              placeholder="auto-computed from first sample if blank"
              className="h-7 font-mono text-[11.5px]"
            />
          </label>
        </div>

        <label className="block space-y-1">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Raw log samples (NDJSON, multiline JSON/XML, or stack traces)
            </span>
            <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
              {samples.length} sample{samples.length === 1 ? '' : 's'}
            </span>
          </div>
          <textarea
            aria-label="Raw log samples"
            rows={4}
            value={samplesText}
            onChange={(e) => setSamplesText(e.target.value)}
            placeholder='{"ts":"2026-11-27T01:00:00Z","src_ip":"10.0.0.5","dst_ip":"198.51.100.7","action":"allow"}'
            className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none focus:border-primary"
          />
        </label>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 text-[11.5px]"
            disabled={samples.length === 0 || profileMutation.isPending}
            onClick={() => profileMutation.mutate()}
          >
            {profileMutation.isPending ? <LoadingIcon className="w-3 h-3 mr-1" /> : <Activity className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />}
            Profile
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 text-[11.5px]"
            disabled={!canCreate || samples.length === 0 || synthMutation.isPending}
            title={!canCreate ? 'Requires parsers:create permission' : undefined}
            onClick={() => synthMutation.mutate({ promote: false })}
          >
            {synthMutation.isPending && !synthMutation.variables?.promote ? (
              <LoadingIcon className="w-3 h-3 mr-1" />
            ) : (
              <Hammer className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
            )}
            Forge
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 text-[11.5px]"
            onClick={openNewEasyMode}
            disabled={compileIrMutation.isPending}
            data-testid="forge-easy-mode-btn"
            title="Open the visual Easy Mode mapper / Recipe YAML editor seeded from your current samples"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
            {irDraft ? 'Reset Easy Mode' : 'Easy Mode'}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 text-[11.5px]"
            disabled={!hasYamlDraft || validateMutation.isPending}
            onClick={() => validateMutation.mutate()}
          >
            {validateMutation.isPending ? (
              <LoadingIcon className="w-3 h-3 mr-1" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
            )}
            Validate
          </Button>
          {hasYamlDraft ? (
            <Button
              type="button"
              size="sm"
              className="h-7 text-[11.5px]"
              disabled={!canEdit || promoteDraftMutation.isPending}
              title={!canEdit ? 'Requires parsers:edit permission' : 'Promote the current parser.yaml draft directly through 5-Gate verification without re-invoking an LLM'}
              onClick={() => promoteDraftMutation.mutate()}
            >
              {promoteDraftMutation.isPending ? (
                <LoadingIcon className="w-3 h-3 mr-1" />
              ) : (
                <Rocket className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
              )}
              Promote Draft
            </Button>
          ) : (
            <Button
              type="button"
              size="sm"
              className="h-7 text-[11.5px]"
              disabled={!canCreate || !canEdit || samples.length === 0 || synthMutation.isPending}
              title={!canCreate || !canEdit ? 'Requires parsers:create and parsers:edit permissions' : undefined}
              onClick={() => synthMutation.mutate({ promote: true })}
            >
              {synthMutation.isPending && synthMutation.variables?.promote ? (
                <LoadingIcon className="w-3 h-3 mr-1" />
              ) : (
                <Rocket className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
              )}
              Forge &amp; Promote
            </Button>
          )}
          {(hasYamlDraft || synthResult || validateResult || promoteResult) && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 text-[11.5px]"
              data-testid="forge-agent-bundle-btn"
              onClick={() => setAgentBundleOpen(true)}
              title="Copy a sanitized Markdown prompt bundle to finish this parser with a coding agent"
            >
              <Terminal className="w-3.5 h-3.5" strokeWidth={1.5} />
              Agent bundle
            </Button>
          )}
        </div>

        {/* Stage-1 Profile output */}
        {profileResult && (
          <div className="rounded-md border border-border bg-background/60 p-2.5 space-y-1.5" data-testid="forge-profile-result">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <span className="text-muted-foreground">Envelope:</span>
              <span className="text-foreground">{profileResult.profile.envelope}</span>
              <span className="text-muted-foreground">· Format:</span>
              <span className="text-foreground">{formatDetectedFormat(profileResult.profile.format)}</span>
              <span className="text-muted-foreground">· Sub-clusters:</span>
              <span className="text-foreground">{profileResult.profile.sub_clusters.length}</span>
            </div>
            {profileResult.profile.sub_clusters.map((cluster) => (
              <div key={cluster.cluster_id} className="font-mono text-[10.5px] text-muted-foreground">
                <span className="text-foreground">{cluster.cluster_id}</span> ({cluster.sample_count} samples) →{' '}
                {cluster.candidate_classes.slice(0, 3).map((c) => `${c.class_name} (${c.class_uid}, ${pct(c.score)})`).join(', ') || 'no class match'}
              </div>
            ))}
          </div>
        )}

        {/* Direct Draft Promote outcome */}
        {promoteResult && (
          <div className="space-y-2" data-testid="forge-promote-result">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{promoteResult.parser_name}</span>
              {promoteResult.revision != null && (
                <span className="text-muted-foreground">v{promoteResult.revision}</span>
              )}
              {promoteResult.promoted ? (
                <span className="px-1.5 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 text-[10px]">
                  DIRECT PROMOTED · gen {promoteResult.generation ?? '—'} · {promoteResult.hotswap_us} µs
                </span>
              ) : (
                <span className="px-1.5 py-0.5 rounded border border-destructive/30 bg-destructive/10 text-destructive text-[10px]">
                  PROMOTION REJECTED
                </span>
              )}
              {promoteResult.synced_nodes && (
                <span className="text-muted-foreground">
                  synced {promoteResult.synced_nodes.length}/{promoteResult.fanout_nodes ?? promoteResult.synced_nodes.length}
                </span>
              )}
            </div>
            {promoteResult.rejection_reason && (
              <p className="text-[11px] font-mono text-destructive">{promoteResult.rejection_reason}</p>
            )}
            {promoteResult.failed_nodes && promoteResult.failed_nodes.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[10.5px] text-amber-700 dark:text-amber-400">
                {promoteResult.failed_nodes.map((f, idx) => (
                  <li key={`${f.node}-${idx}`}>
                    • {f.node}{f.status ? ` (HTTP ${f.status})` : ''}: {f.error}
                  </li>
                ))}
              </ul>
            )}
            {promoteResult.verification && <VerificationStrip report={promoteResult.verification} />}
          </div>
        )}

        {/* Synthesis outcome */}
        {synthResult && !promoteResult && (
          <div className="space-y-2" data-testid="forge-synth-result">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{synthResult.parser_name}</span>
              <span className="text-muted-foreground">source_type={synthResult.source_type}</span>
              <span className="text-muted-foreground">backend={synthResult.backend_used}</span>
              <span className="text-muted-foreground">rounds={synthResult.rounds_used}</span>
              {synthResult.promoted ? (
                <span className="px-1.5 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 text-[10px]">
                  PROMOTED · gen {synthResult.generation ?? '—'} · {synthResult.hotswap_us} µs
                </span>
              ) : (
                <span className="px-1.5 py-0.5 rounded border border-border bg-muted text-muted-foreground text-[10px]">
                  DRAFT
                </span>
              )}
            </div>
            {synthResult.rejection_reason && (
              <p className="text-[11px] font-mono text-destructive">{synthResult.rejection_reason}</p>
            )}
            <VerificationStrip report={synthResult.verification} />
          </div>
        )}

        {/* Easy Mode Mapper OR raw parser.yaml inspector / direct promote editor */}
        {irDraft ? (
          <EasyModeParserEditor
            key={easyEditorKey}
            ir={irDraft}
            recipeYaml={recipeYamlDraft}
            compiledVrl={compiledVrl}
            parserYaml={yamlDraft}
            autoNormalize={easyAutoNormalize}
            samples={samples}
            profiledFieldPaths={profiledFieldPaths}
            verification={compileVerification}
            previews={compilePreviews}
            compiling={compileIrMutation.isPending}
            compileError={compileError}
            dirty={easyDirty}
            onIrChange={(next) => {
              setIrDraft(next);
              setEasyDirty(true);
            }}
            onRecipeYamlChange={(next) => {
              setRecipeYamlDraft(next);
              setEasyDirty(true);
            }}
            onAutoNormalizeChange={(next) => {
              setEasyAutoNormalize(next);
              setEasyDirty(true);
            }}
            onParserYamlChange={(next) => setYamlDraft(next)}
            onCompileFromIr={(overrideIr, overrideAuto) =>
              compileIrMutation.mutate({
                ir: overrideIr ?? irDraft,
                autoNormalize: overrideAuto ?? easyAutoNormalize,
              })
            }
            onCompileFromRecipeYaml={(overrideYaml) =>
              compileIrMutation.mutate({
                recipeYaml: overrideYaml ?? recipeYamlDraft,
                autoNormalize: easyAutoNormalize,
              })
            }
            onCloseEasyMode={() => setIrDraft(null)}
          />
        ) : (
          <label className="block space-y-1">
            <div className="flex items-center justify-between">
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                parser.yaml (editable for Validate &amp; Direct Promote)
              </span>
              {hasYamlDraft && (
                <button
                  type="button"
                  className="font-mono text-[10px] text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setYamlDraft('');
                    setPromoteResult(null);
                    setValidateResult(null);
                  }}
                >
                  Clear draft
                </button>
              )}
            </div>
            <textarea
              aria-label="Parser YAML"
              rows={5}
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              placeholder="Forge a parser above, open Easy Mode, or paste parser.yaml to run 5-Gate + golden verification or Promote Draft directly…"
              className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none focus:border-primary"
            />
          </label>
        )}

        {validateResult && (
          <div className="space-y-2" data-testid="forge-validate-result">
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
              <span className={validateResult.passed ? 'text-emerald-700 dark:text-emerald-400 font-semibold' : 'text-destructive font-semibold'}>
                {validateResult.passed ? 'Validation Passed' : 'Validation Failed'}
              </span>
              <span className="text-muted-foreground">
                goldens {validateResult.golden_passed}/{validateResult.golden_total}
              </span>
              <span className="text-muted-foreground">OCSF {validateResult.ocsf_version}</span>
            </div>
            {validateResult.golden_failures.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[10.5px] text-destructive">
                {validateResult.golden_failures.map((f, idx) => (
                  <li key={idx}>• {f}</li>
                ))}
              </ul>
            )}
            <VerificationStrip report={validateResult.verification} />
          </div>
        )}
      </section>

      {/* Live Schema-Drift Telemetry & 1-Click Drift Repair */}
      <section className="rounded-md border border-border bg-card/30 overflow-hidden" data-testid="forge-drift-section">
        <div className="px-3.5 py-2 border-b border-border flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Wrench className="w-3.5 h-3.5 text-amber-700 dark:text-amber-400" strokeWidth={1.5} />
            <h3 className="text-[12px] font-medium text-foreground">Live Schema-Drift Telemetry</h3>
            <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
              {status?.drift_telemetry.length ?? 0}
            </span>
          </div>
          <span className="font-mono text-[10px] text-muted-foreground">
            Policy: ≥{driftPolicy.min_events} events · fallback &gt;{pct(driftPolicy.max_fallback_ratio)} · spike &gt;{pct(driftPolicy.max_unmapped_spike_ratio)}
          </span>
        </div>

        {repairResult && (
          <div className="px-3.5 py-2.5 border-b border-border bg-background/60 space-y-1.5" data-testid="forge-repair-result">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{repairResult.parser_name}</span>
              <span
                className={cn(
                  'px-1.5 py-0.5 rounded border text-[10px]',
                  repairResult.promoted_v2
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                    : repairResult.promotion_allowed
                      ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-400'
                      : 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400',
                )}
              >
                {repairResult.promoted_v2
                  ? `v2 PROMOTED (${repairResult.hotswap_us} µs)`
                  : repairResult.v1_kept_live
                    ? 'v1 KEPT LIVE'
                    : 'DRY RUN'}
              </span>
              <span className="text-muted-foreground">
                goldens {repairResult.golden_passed}/{repairResult.golden_total}
              </span>
              {repairResult.backend_used && (
                <span className="text-muted-foreground">backend={repairResult.backend_used}</span>
              )}
            </div>
            {repairResult.blocked_reason && (
              <p className="font-mono text-[10.5px] text-amber-700 dark:text-amber-400">{repairResult.blocked_reason}</p>
            )}
            {repairResult.regression_errors.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[10.5px] text-destructive">
                {repairResult.regression_errors.map((err, i) => (
                  <li key={i}>• {err}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {!status || status.drift_telemetry.length === 0 ? (
          <div className="px-3.5 py-4 text-[11.5px] text-muted-foreground">
            No schema drift recorded across active parsers.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border bg-card/60 text-left font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="py-1.5 px-3 font-medium">Parser</th>
                  <th className="py-1.5 px-3 font-medium">State</th>
                  <th className="py-1.5 px-3 font-medium text-right">Events</th>
                  <th className="py-1.5 px-3 font-medium text-right">Fallback %</th>
                  <th className="py-1.5 px-3 font-medium text-right">Unmapped Spike %</th>
                  <th className="py-1.5 px-3 font-medium">Novel Unmapped Keys</th>
                  <th className="py-1.5 px-3 font-medium text-right">Repair</th>
                </tr>
              </thead>
              <tbody>
                {status.drift_telemetry.map((snap) => {
                  const drifted = isDrifted(snap, driftPolicy);
                  const ratio = effectiveDriftRatio(snap);
                  const busy = repairMutation.isPending && repairingParser === snap.parser_name;
                  return (
                    <tr key={snap.parser_name} className="border-b border-border/60 last:border-b-0 hover:bg-muted/20">
                      <td className="py-1.5 px-3 font-mono text-[11px]">
                        <span className="text-foreground">{snap.parser_name}</span>
                        {snap.auto_forged && (
                          <span className="ml-1.5 text-[9.5px] px-1 py-px rounded border border-border text-muted-foreground">
                            auto
                          </span>
                        )}
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        <span
                          data-testid={`drift-badge-${snap.parser_name}`}
                          className={cn(
                            'px-1.5 py-0.5 rounded border uppercase',
                            drifted
                              ? 'border-destructive/40 bg-destructive/10 text-destructive'
                              : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
                          )}
                          title={`Effective drift ratio: ${pct(ratio)}`}
                        >
                          {drifted ? 'Drifted' : 'Healthy'}
                        </span>
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[11px] text-right">{snap.total_events.toLocaleString()}</td>
                      <td
                        className={cn(
                          'py-1.5 px-3 font-mono text-[11px] text-right',
                          snap.fallback_ratio > driftPolicy.max_fallback_ratio ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground',
                        )}
                      >
                        {pct(snap.fallback_ratio)}
                      </td>
                      <td
                        className={cn(
                          'py-1.5 px-3 font-mono text-[11px] text-right',
                          snap.unmapped_spike_ratio > driftPolicy.max_unmapped_spike_ratio ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground',
                        )}
                      >
                        {pct(snap.unmapped_spike_ratio)}
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[10.5px] text-muted-foreground">
                        {snap.novel_unmapped_keys.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {snap.novel_unmapped_keys.slice(0, 5).map((k) => (
                              <span
                                key={k}
                                className={cn(
                                  'px-1 py-px rounded border',
                                  drifted
                                    ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                                    : 'border-border bg-muted/40 text-muted-foreground',
                                )}
                              >
                                {k}
                              </span>
                            ))}
                            {snap.novel_unmapped_keys.length > 5 && (
                              <span className="text-muted-foreground">+{snap.novel_unmapped_keys.length - 5}</span>
                            )}
                          </div>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-1.5 px-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 text-[10.5px] font-mono"
                            disabled={!canEdit || repairMutation.isPending || (!drifted && snap.unmapped_key_spike_samples.length === 0)}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              repairMutation.mutate({
                                parserName: snap.parser_name,
                                driftedSamples: snap.unmapped_key_spike_samples,
                                promote: false,
                              })
                            }
                          >
                            {busy ? <LoadingIcon className="w-3 h-3" /> : 'Dry Repair'}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            className="h-6 text-[10.5px] font-mono"
                            disabled={!canEdit || repairMutation.isPending || (!drifted && snap.unmapped_key_spike_samples.length === 0)}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              repairMutation.mutate({
                                parserName: snap.parser_name,
                                driftedSamples: snap.unmapped_key_spike_samples,
                                promote: true,
                              })
                            }
                          >
                            Repair &amp; Promote
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Persisted Auto-Forged Parser Registry + Lifecycle Controls */}
      <section className="rounded-md border border-border bg-card/30 overflow-hidden" data-testid="forge-inventory-section">
        <div className="px-3.5 py-2 border-b border-border flex items-center justify-between gap-2">
          <span className="text-[12px] font-medium text-foreground">Persisted Auto-Forged Parsers</span>
          <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
            {activeParserCount} active · {unifiedParsers.length} total
          </span>
        </div>
        {unifiedParsers.length === 0 ? (
          <div className="px-3.5 py-4 text-[11.5px] text-muted-foreground">
            No auto-forged parsers promoted yet. Paste raw log samples above and click Forge &amp; Promote.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border bg-card/60 text-left font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="py-1.5 px-3 font-medium">Parser</th>
                  <th className="py-1.5 px-3 font-medium">Status</th>
                  <th className="py-1.5 px-3 font-medium">Source Type</th>
                  <th className="py-1.5 px-3 font-medium">Rev</th>
                  <th className="py-1.5 px-3 font-medium">Backend</th>
                  <th className="py-1.5 px-3 font-medium">Fingerprints</th>
                  <th className="py-1.5 px-3 font-medium">Updated</th>
                  <th className="py-1.5 px-3 font-medium text-right">Manage</th>
                </tr>
              </thead>
              <tbody>
                {unifiedParsers.map((p) => {
                  const isDisabled = p.status === 'disabled';
                  const toggling = statusToggleMutation.isPending && togglingParser === p.parserName;
                  return (
                    <tr key={p.parserName} className="border-b border-border/60 last:border-b-0 hover:bg-muted/20">
                      <td className="py-1.5 px-3 font-mono text-[11px] text-foreground">
                        <div>{p.parserName}</div>
                        {p.lastDriftBlockedReason && (
                          <div className="text-[10px] text-amber-700 dark:text-amber-400 mt-0.5">{p.lastDriftBlockedReason}</div>
                        )}
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        <span
                          className={cn(
                            'px-1.5 py-0.5 rounded border uppercase',
                            isDisabled
                              ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                              : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
                          )}
                        >
                          {isDisabled ? 'Disabled' : 'Active'}
                        </span>
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[11px] text-muted-foreground">{p.sourceType}</td>
                      <td className="py-1.5 px-3 font-mono text-[11px]">v{p.revision}</td>
                      <td className="py-1.5 px-3 font-mono text-[11px] text-muted-foreground">{p.backendOrActor}</td>
                      <td className="py-1.5 px-3 font-mono text-[10.5px] text-muted-foreground">
                        {p.fingerprints.length > 0 ? (
                          <>
                            {p.fingerprints.slice(0, 2).join(', ')}
                            {p.fingerprints.length > 2 ? ` +${p.fingerprints.length - 2}` : ''}
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[10.5px] text-muted-foreground">{p.updatedLabel}</td>
                      <td className="py-1.5 px-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          {p.persistedInPg && (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-6 px-2 text-[10.5px] font-mono"
                              disabled={loadingEditParser === p.parserName}
                              onClick={() => void editPersistedParser(p.parserName)}
                              title={`Load latest revision of ${p.parserName} into Easy Mode`}
                            >
                              {loadingEditParser === p.parserName ? (
                                <LoadingIcon className="w-3 h-3 mr-1" />
                              ) : (
                                <Pencil className="w-3 h-3 mr-1" strokeWidth={1.5} />
                              )}
                              Edit
                            </Button>
                          )}
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px] font-mono"
                            onClick={() => {
                              setExpandedRevision(null);
                              setRevisionsParser(p.parserName);
                            }}
                          >
                            <History className="w-3 h-3 mr-1" strokeWidth={1.5} />
                            Revisions
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px] font-mono"
                            disabled={!canEdit || toggling}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              statusToggleMutation.mutate({
                                parserName: p.parserName,
                                nextStatus: isDisabled ? 'active' : 'disabled',
                              })
                            }
                          >
                            {toggling ? (
                              <LoadingIcon className="w-3 h-3" />
                            ) : isDisabled ? (
                              <>
                                <PlayCircle className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                Enable
                              </>
                            ) : (
                              <>
                                <PauseCircle className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                Disable
                              </>
                            )}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px] font-mono text-destructive hover:text-destructive"
                            disabled={!canEdit || deleteMutation.isPending}
                            title={!canEdit ? 'Requires parsers:edit permission' : `Delete ${p.parserName}`}
                            onClick={() => setDeleteTarget(p.parserName)}
                          >
                            <Trash2 className="w-3 h-3" strokeWidth={1.5} />
                            <span className="sr-only">Delete {p.parserName}</span>
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Immutable Revisions & Rollback Drawer */}
      <DetailSheet
        open={revisionsParser !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRevisionsParser(null);
            setExpandedRevision(null);
          }
        }}
        size="lg"
        breadcrumb={['OCSF Forge', 'Revisions']}
        title={revisionsParser ?? ''}
        description="Immutable PostgreSQL revision log. Rollback persists a new revision and syncs all ingest nodes."
        meta={
          revisionsQuery.data && (
            <span className="font-mono text-[10.5px] text-muted-foreground">
              tenant={revisionsQuery.data.tenant_id} · current=
              {revisionsQuery.data.current_revision != null ? `v${revisionsQuery.data.current_revision}` : 'deleted'}
              {revisionsQuery.data.status ? ` · status=${revisionsQuery.data.status}` : ''}
            </span>
          )
        }
        data-testid="forge-revisions-sheet"
      >
        {revisionsQuery.isLoading && (
          <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground py-4">
            <LoadingIcon className="w-3.5 h-3.5" />
            Loading immutable revisions…
          </div>
        )}
        {revisionsQuery.error && (
          <div role="alert" className="rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive">
            {(revisionsQuery.error as Error).message || 'Failed to load parser revisions.'}
          </div>
        )}
        {revisionsQuery.data && revisionsQuery.data.revisions.length === 0 && (
          <div className="text-[11.5px] text-muted-foreground py-4">
            No persisted revisions recorded in Postgres for this parser yet.
          </div>
        )}
        {revisionsQuery.data && revisionsQuery.data.revisions.length > 0 && (
          <div className="space-y-2.5">
            {revisionsQuery.data.revisions.map((rev) => {
              const isCurrent = revisionsQuery.data.current_revision === rev.revision;
              const isExpanded = expandedRevision === rev.revision;
              return (
                <div
                  key={rev.revision}
                  className="rounded-md border border-border bg-background/60 p-3 space-y-2"
                  data-testid={`forge-revision-row-v${rev.revision}`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span className="font-semibold text-foreground">v{rev.revision}</span>
                      {isCurrent && (
                        <span className="px-1.5 py-0.5 rounded border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 text-[9.5px] uppercase">
                          Current
                        </span>
                      )}
                      <span className="text-foreground">{rev.change_reason}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-6 px-2 text-[10.5px] font-mono"
                        onClick={() => setExpandedRevision(isExpanded ? null : rev.revision)}
                      >
                        {isExpanded ? 'Hide YAML' : 'View YAML'}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-6 px-2 text-[10.5px] font-mono"
                        onClick={() => loadRevisionIntoEditor(rev)}
                      >
                        Load Draft
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        className="h-6 px-2 text-[10.5px] font-mono"
                        disabled={!canEdit || isCurrent || rollbackMutation.isPending}
                        title={
                          !canEdit
                            ? 'Requires parsers:edit permission'
                            : isCurrent
                              ? 'Already active revision'
                              : `Roll back to v${rev.revision}`
                        }
                        onClick={() => {
                          if (!revisionsParser) return;
                          rollbackMutation.mutate({ parserName: revisionsParser, revision: rev.revision });
                        }}
                      >
                        <RotateCcw className="w-3 h-3 mr-1" strokeWidth={1.5} />
                        Rollback
                      </Button>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-muted-foreground">
                    <span>created {formatIsoTimestamp(rev.created_at)}</span>
                    {rev.created_by && <span>by {rev.created_by}</span>}
                  </div>
                  {isExpanded && (
                    <pre className="rounded border border-border bg-card/60 p-2 font-mono text-[10.5px] text-foreground overflow-x-auto max-h-64 whitespace-pre-wrap">
                      {rev.yaml_body}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </DetailSheet>

      {/* Dynamic Forge Profiles Drawer (NAN-6107) */}
      <DetailSheet
        open={profilesOpen}
        onOpenChange={setProfilesOpen}
        title="Forge Profiler Profiles"
        description="Hot-reloadable framing rules, OCSF 1.10.0 class hints, and field bindings — update remotely or locally without upgrading the SIEM binary."
      >
        <div className="space-y-4">
          <div className="rounded border border-border bg-background/60 p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                Remote / Local Hot-Reload
              </span>
              {profilesQuery.data?.revision && (
                <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                  rev {profilesQuery.data.revision}
                </span>
              )}
            </div>
            <Input
              value={profilesSyncUrl}
              onChange={(e) => setProfilesSyncUrl(e.target.value)}
              disabled={airGap}
              placeholder={profilesQuery.data?.default_sync_url || 'https://github.com/nano-rs/forge-profiles'}
              className="h-7 font-mono text-[11px]"
              aria-label="Forge profiles remote sync URL"
            />
            <div className="flex flex-wrap items-center gap-2">
              {!airGap && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px] font-mono"
                  disabled={!canEdit || syncProfilesMutation.isPending}
                  title={!canEdit ? 'Requires parsers:edit permission' : 'Fetch and hot-reload profiles from GitHub or bundle URL'}
                  onClick={() => syncProfilesMutation.mutate({ localOnly: false })}
                >
                  <RefreshCw
                    className={cn('w-3 h-3 mr-1', syncProfilesMutation.isPending && 'animate-spin')}
                    strokeWidth={1.5}
                  />
                  Sync Remote
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 text-[11px] font-mono"
                disabled={!canEdit || syncProfilesMutation.isPending}
                title={!canEdit ? 'Requires parsers:edit permission' : 'Hot-reload local drop-in YAML files without network access'}
                onClick={() => syncProfilesMutation.mutate({ localOnly: true })}
              >
                Reload Local
              </Button>
              {airGap && (
                <span className="font-mono text-[10px] text-muted-foreground" data-testid="forge-profiles-airgap-note">
                  <Term id="air-gapped">Air-gapped</Term> mode: remote sync disabled
                </span>
              )}
            </div>
            {profilesQuery.data?.profiles_dir && (
              <div className="font-mono text-[10px] text-muted-foreground truncate" title={profilesQuery.data.profiles_dir}>
                drop-in dir: <span className="text-foreground">{profilesQuery.data.profiles_dir}</span>
              </div>
            )}
          </div>

          {profilesQuery.isLoading ? (
            <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground py-2">
              <LoadingIcon className="w-3.5 h-3.5" />
              Loading active profiles…
            </div>
          ) : profilesQuery.error ? (
            <div role="alert" className="rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive">
              {(profilesQuery.error as Error).message || 'Failed to load forge profiles.'}
            </div>
          ) : (
            <div className="space-y-2">
              <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                Active Profiles ({profilesQuery.data?.total ?? 0})
              </div>
              {(profilesQuery.data?.profiles ?? []).map((prof) => (
                <div
                  key={prof.id}
                  className="rounded border border-border bg-background/60 px-2.5 py-2 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="font-mono text-[11.5px] font-semibold text-foreground">{prof.id}</span>
                      <span className="text-[11px] text-muted-foreground ml-2">{prof.display_name}</span>
                    </div>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-border bg-card text-muted-foreground shrink-0">
                      {prof.source}
                    </span>
                  </div>
                  {prof.description && (
                    <p className="text-[11px] text-muted-foreground leading-snug">{prof.description}</p>
                  )}
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-muted-foreground tabular-nums">
                    <span>class_uid <strong className="text-foreground">{prof.class_uid}</strong></span>
                    <span>bindings <strong className="text-foreground">{prof.bindings_count}</strong></span>
                    {prof.has_extract_regex && <span className="text-emerald-700 dark:text-emerald-400">extract_regex</span>}
                    <span>digest {prof.digest.slice(0, 8)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </DetailSheet>

      {/* Coding-Agent Handoff Drawer */}
      <ForgeAgentBundleSheet
        open={agentBundleOpen}
        onOpenChange={setAgentBundleOpen}
        logSourceSlug={
          sourceHint.trim() ||
          synthResult?.source_type ||
          validateResult?.parser_name ||
          'custom_source'
        }
        fingerprint={fingerprint.trim() || synthResult?.fingerprint || null}
        ocsfVersion={
          synthResult?.ocsf_version ||
          validateResult?.ocsf_version ||
          status?.ocsf_version ||
          '1.10.0'
        }
        samples={samples}
        parserYaml={yamlDraft || promoteResult?.parser_yaml || synthResult?.parser_yaml || null}
        parserVrl={promoteResult?.vrl_code || synthResult?.vrl_code || synthResult?.parser_vrl || null}
        verification={
          validateResult?.verification ??
          promoteResult?.verification ??
          synthResult?.verification ??
          null
        }
        rejectionReason={promoteResult?.rejection_reason ?? synthResult?.rejection_reason ?? null}
      />

      {/* Destructive Delete Confirmation */}
      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`Delete forged parser ${deleteTarget ?? ''}?`}
        description={
          <>
            This archives a final immutable deletion marker in PostgreSQL, removes{' '}
            <span className="font-mono text-foreground font-medium">{deleteTarget}</span> from active routing,
            and notifies all configured ingest nodes.
          </>
        }
        confirmLabel="Delete Parser"
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget);
          }
        }}
      />
    </div>
  );
}

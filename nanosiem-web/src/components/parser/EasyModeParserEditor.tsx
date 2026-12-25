// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Easy Mode declarative parser editor (`OcsfParserIr` + concise Recipe YAML).
 *
 * Lets operators build and customize OCSF 1.10.0 parsers visually or via concise
 * Recipe YAML, compiles deterministically to VRL + `parser.yaml` via
 * `POST /api/parsers/forge/compile-ir`, previews live Raw -> Normalized OCSF
 * outputs (including automatic Rust enum/profile/type/unmapped normalization),
 * and keeps compiled VRL + raw `parser.yaml` inspectable or detachable.
 */

import { useId, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileCode2,
  Play,
  Plus,
  SlidersHorizontal,
  Table2,
  Trash2,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { VrlLine } from '@/components/editor/VrlHighlight';
import { useVrlHighlight } from '@/components/editor/use-vrl-highlight';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { CodeBlock } from '@/components/ui/code-block';
import { Input } from '@/components/ui/input';
import { Term } from '@/components/ui/term';
import { detectCodeLanguage } from '@/lib/code-highlight';
import { api } from '@/lib/api';
import type {
  ForgeBranchSpec,
  ForgeCompileIrPreview,
  ForgeFieldBinding,
  ForgeParserIr,
  ForgeProfileResponse,
  ForgeSchemaClassSummary,
  ForgeSchemaFieldInfo,
  ForgeTransformOp,
  ForgeVerificationReport,
} from '@/lib/api/parsers-forge';
import { cn } from '@/lib/utils';

export type EasyModeTab = 'visual' | 'recipe' | 'compiled';

export type SimpleTransformKind =
  | 'path'
  | 'lowercase'
  | 'uppercase'
  | 'to_int'
  | 'to_float'
  | 'to_bool'
  | 'to_string'
  | 'ip_guard'
  | 'hostname_guard'
  | 'parse_timestamp'
  | 'basename'
  | 'split_host_port_host'
  | 'split_host_port_port'
  | 'wrap_array'
  | 'constant';

const SIMPLE_TRANSFORM_OPTIONS: Array<{ value: SimpleTransformKind; label: string }> = [
  { value: 'path', label: 'Direct field' },
  { value: 'lowercase', label: 'Lowercase' },
  { value: 'uppercase', label: 'Uppercase' },
  { value: 'to_int', label: 'Integer' },
  { value: 'to_float', label: 'Float' },
  { value: 'to_bool', label: 'Boolean' },
  { value: 'to_string', label: 'String' },
  { value: 'ip_guard', label: 'IP address' },
  { value: 'hostname_guard', label: 'Hostname (non-IP)' },
  { value: 'parse_timestamp', label: 'Timestamp -> ms' },
  { value: 'basename', label: 'File basename' },
  { value: 'split_host_port_host', label: 'Host from host:port' },
  { value: 'split_host_port_port', label: 'Port from host:port' },
  { value: 'wrap_array', label: 'Wrap in array' },
  { value: 'constant', label: 'Constant literal' },
];

const FALLBACK_ENVELOPES = [
  'none',
  'syslog_prefix',
  'splunk_hec',
  'single_message_json',
  'aws_event_bridge',
  'azure_event_hub',
];

const FALLBACK_FORMATS = [
  'json',
  'key_value',
  'cef',
  'leef',
  'syslog',
  'apache_combined',
  'apache_common',
  'nginx_combined',
  'xml',
  'csv',
  'json_or_kv',
  'section_kv',
  'unstructured_text',
];

const FALLBACK_CLASSES: ForgeSchemaClassSummary[] = [
  {
    class_uid: 3002,
    class_name: 'Authentication',
    category_uid: 3,
    category_name: 'Identity & Access Management',
    activities: [
      { id: 1, name: 'Logon' },
      { id: 2, name: 'Logoff' },
      { id: 3, name: 'Authentication Ticket' },
      { id: 4, name: 'Service Ticket Request' },
      { id: 5, name: 'Service Ticket Renew' },
      { id: 6, name: 'Preauth' },
    ],
  },
  {
    class_uid: 4001,
    class_name: 'Network Activity',
    category_uid: 4,
    category_name: 'Network Activity',
    activities: [
      { id: 1, name: 'Open' },
      { id: 2, name: 'Close' },
      { id: 5, name: 'Refuse' },
      { id: 6, name: 'Traffic' },
    ],
  },
  {
    class_uid: 4002,
    class_name: 'HTTP Activity',
    category_uid: 4,
    category_name: 'Network Activity',
    activities: [
      { id: 1, name: 'Connect' },
      { id: 2, name: 'Delete' },
      { id: 3, name: 'Get' },
      { id: 6, name: 'Post' },
      { id: 7, name: 'Put' },
    ],
  },
  {
    class_uid: 4003,
    class_name: 'DNS Activity',
    category_uid: 4,
    category_name: 'Network Activity',
    activities: [
      { id: 1, name: 'Query' },
      { id: 2, name: 'Response' },
      { id: 6, name: 'Traffic' },
    ],
  },
  {
    class_uid: 1007,
    class_name: 'Process Activity',
    category_uid: 1,
    category_name: 'System Activity',
    activities: [
      { id: 1, name: 'Launch' },
      { id: 2, name: 'Terminate' },
      { id: 3, name: 'Open' },
      { id: 4, name: 'Inject' },
    ],
  },
  {
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activities: [
      { id: 1, name: 'Create' },
      { id: 2, name: 'Update' },
      { id: 3, name: 'Close' },
    ],
  },
];

export interface ParsedSimpleTransform {
  kind: SimpleTransformKind | 'complex';
  sourceExpr: string;
  summary?: string;
}

function segmentsToDotted(segments: string[]): string {
  return segments.join('.');
}

function dottedToSegments(expr: string, preserveEmpty = false): string[] {
  if (expr === '') return [];
  const parts = expr.split('.').map((s) => s.trim());
  return preserveEmpty ? parts : parts.filter((s) => s.length > 0);
}

function sanitizeTransform(op: ForgeTransformOp): ForgeTransformOp {
  switch (op.op) {
    case 'path':
      return { op: 'path', segments: op.segments.map((s) => s.trim()).filter((s) => s.length > 0) };
    case 'coalesce':
      return {
        op: 'coalesce',
        paths: op.paths.map((p) => p.map((s) => s.trim()).filter((s) => s.length > 0)),
      };
    case 'lowercase':
    case 'uppercase':
    case 'to_int':
    case 'to_float':
    case 'to_bool':
    case 'to_string':
    case 'wrap_array':
    case 'basename':
    case 'ip_guard':
    case 'hostname_guard':
      return { ...op, input: sanitizeTransform(op.input) };
    case 'split_host_port':
    case 'split_index':
    case 'regex_extract':
    case 'parse_timestamp':
    case 'kv_hash_extract':
    case 'enum_map':
    case 'hash_entry_array':
      return { ...op, input: sanitizeTransform(op.input) };
    default:
      return op;
  }
}

/** Clean up intermediate trailing empty path segments before sending an IR to `/compile-ir`. */
export function sanitizeIrForCompile(ir: ForgeParserIr): ForgeParserIr {
  const disc = ir.router.discriminator_path
    ? ir.router.discriminator_path.map((s) => s.trim()).filter((s) => s.length > 0)
    : null;
  return {
    ...ir,
    router: {
      discriminator_path: disc && disc.length > 0 ? disc : null,
      branches: ir.router.branches.map((b) => ({
        ...b,
        time: b.time ? sanitizeTransform(b.time) : null,
        bindings: b.bindings
          .filter((bind) => bind.target_path.trim().length > 0)
          .map((bind) => ({
            ...bind,
            target_path: bind.target_path.trim(),
            transform: sanitizeTransform(bind.transform),
          })),
      })),
    },
  };
}

/**
 * Unwrap a `ForgeTransformOp` into a 1-row visual editor representation, or
 * mark it as `complex` so advanced IR ops (enum maps, concats, object builders)
 * are preserved losslessly without accidental clobbering.
 */
export function inspectTransform(op: ForgeTransformOp): ParsedSimpleTransform {
  if (op.op === 'path') {
    return { kind: 'path', sourceExpr: segmentsToDotted(op.segments) };
  }
  if (op.op === 'constant') {
    return {
      kind: 'constant',
      sourceExpr: typeof op.value === 'string' ? op.value : JSON.stringify(op.value),
    };
  }
  if (
    (op.op === 'lowercase' ||
      op.op === 'uppercase' ||
      op.op === 'to_int' ||
      op.op === 'to_float' ||
      op.op === 'to_bool' ||
      op.op === 'to_string' ||
      op.op === 'ip_guard' ||
      op.op === 'hostname_guard' ||
      op.op === 'parse_timestamp' ||
      op.op === 'basename' ||
      op.op === 'wrap_array') &&
    op.input.op === 'path'
  ) {
    return { kind: op.op, sourceExpr: segmentsToDotted(op.input.segments) };
  }
  if (op.op === 'split_host_port' && op.input.op === 'path') {
    return {
      kind: op.part === 'port' ? 'split_host_port_port' : 'split_host_port_host',
      sourceExpr: segmentsToDotted(op.input.segments),
    };
  }
  if (op.op === 'coalesce') {
    const paths = op.paths.map(segmentsToDotted).join(' | ');
    return { kind: 'complex', sourceExpr: paths, summary: `coalesce(${paths})` };
  }
  return {
    kind: 'complex',
    sourceExpr: '',
    summary: `${op.op}(...) — edit in Recipe YAML`,
  };
}

/** Build a typed `ForgeTransformOp` from a visual row's transform kind and source expression. */
export function buildSimpleTransform(
  kind: SimpleTransformKind,
  rawExpr: string,
  preserveEmptySegments = false,
): ForgeTransformOp {
  const trimmed = rawExpr.trim();
  if (kind === 'constant') {
    if (trimmed === 'true') return { op: 'constant', value: true };
    if (trimmed === 'false') return { op: 'constant', value: false };
    if (/^-?\d+$/.test(trimmed)) return { op: 'constant', value: Number(trimmed) };
    return { op: 'constant', value: rawExpr };
  }
  const segs = dottedToSegments(preserveEmptySegments ? rawExpr : trimmed || 'field', preserveEmptySegments);
  const pathOp: ForgeTransformOp = { op: 'path', segments: segs };
  switch (kind) {
    case 'path':
      return pathOp;
    case 'split_host_port_host':
      return { op: 'split_host_port', input: pathOp, part: 'host' };
    case 'split_host_port_port':
      return { op: 'split_host_port', input: pathOp, part: 'port' };
    case 'parse_timestamp':
      return { op: 'parse_timestamp', input: pathOp, format_hint: null };
    default:
      return { op: kind, input: pathOp };
  }
}

function sanitizeIdentifier(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || fallback;
}

function collectJsonLeafPaths(obj: Record<string, unknown>, prefix: string[] = []): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const next = [...prefix, k];
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
      out.push(...collectJsonLeafPaths(v as Record<string, unknown>, next));
    } else {
      out.push(next.join('.'));
    }
  }
  return out;
}

function guessBindingsFromPaths(paths: string[], classUid: number): {
  time?: ForgeTransformOp;
  bindings: ForgeFieldBinding[];
} {
  let time: ForgeTransformOp | undefined;
  const bindings: ForgeFieldBinding[] = [];
  const usedTargets = new Set<string>();
  const isAuthClass = classUid === 3002;

  const add = (target: string, op: ForgeTransformOp) => {
    if (usedTargets.has(target)) return;
    usedTargets.add(target);
    bindings.push({ target_path: target, transform: op, omit_if_empty: true });
  };

  for (const full of paths) {
    const leaf = full.split('.').pop()?.toLowerCase() ?? '';
    const segments = dottedToSegments(full);
    const pathOp: ForgeTransformOp = { op: 'path', segments };

    if (!time && ['ts', 'timestamp', 'time', 'event_time', 'created_at', '@timestamp'].includes(leaf)) {
      time = { op: 'parse_timestamp', input: pathOp, format_hint: null };
      continue;
    }
    if (['src_ip', 'source_ip', 'client_ip', 'src', 'ip', 'remote_ip'].includes(leaf)) {
      add('src_endpoint.ip', { op: 'ip_guard', input: pathOp });
    } else if (['src_port', 'source_port', 'sport'].includes(leaf)) {
      add('src_endpoint.port', { op: 'to_int', input: pathOp });
    } else if (['dst_ip', 'dest_ip', 'destination_ip', 'dst', 'server_ip'].includes(leaf)) {
      add('dst_endpoint.ip', { op: 'ip_guard', input: pathOp });
    } else if (['dst_port', 'dest_port', 'destination_port', 'dport'].includes(leaf)) {
      add('dst_endpoint.port', { op: 'to_int', input: pathOp });
    } else if (['user', 'username', 'user_name', 'actor', 'account'].includes(leaf)) {
      add(isAuthClass ? 'user.name' : 'actor.user.name', { op: 'to_string', input: pathOp });
    } else if (['email', 'user_email'].includes(leaf)) {
      add(isAuthClass ? 'user.email_addr' : 'actor.user.email_addr', { op: 'lowercase', input: pathOp });
    } else if (['service', 'svc', 'app', 'application'].includes(leaf)) {
      add('service.name', { op: 'to_string', input: pathOp });
    } else if (['host', 'hostname', 'device', 'computer'].includes(leaf)) {
      add('device.hostname', { op: 'hostname_guard', input: pathOp });
    } else if (['msg', 'message', 'detail', 'reason'].includes(leaf)) {
      add('message', { op: 'to_string', input: pathOp });
    }
  }

  return { time, bindings };
}

/**
 * Create a clean, valid starter `ForgeParserIr` from optional source hint,
 * pasted samples, or Stage-1 profiler output.
 */
export function buildStarterIr({
  sourceHint,
  samples,
  profile,
}: {
  sourceHint?: string;
  samples?: string[];
  profile?: ForgeProfileResponse | null;
}): ForgeParserIr {
  const sourceType = sanitizeIdentifier(sourceHint ?? '', 'custom_feed');
  const parserName = sourceType.endsWith('_ocsf') ? sourceType : `${sourceType}_ocsf`;
  const firstCluster = profile?.profile.sub_clusters?.[0];
  const topCandidate = firstCluster?.candidate_classes?.[0];

  const classUid = topCandidate?.class_uid && topCandidate.class_uid > 0 ? topCandidate.class_uid : 3002;
  let className = topCandidate?.class_name || 'Authentication';
  let categoryUid = classUid === 4001 || classUid === 4002 || classUid === 4003 ? 4 : 3;
  let categoryName = categoryUid === 4 ? 'Network Activity' : 'Identity & Access Management';

  const matchedFallback = FALLBACK_CLASSES.find((c) => c.class_uid === classUid);
  if (matchedFallback) {
    className = matchedFallback.class_name;
    categoryUid = matchedFallback.category_uid;
    categoryName = matchedFallback.category_name;
  }

  // Extract discovered field paths from profile or first JSON sample
  let discoveredPaths: string[] = firstCluster ? Object.keys(firstCluster.fields) : [];
  if (discoveredPaths.length === 0 && samples && samples.length > 0) {
    try {
      const parsed = JSON.parse(samples[0]);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        discoveredPaths = collectJsonLeafPaths(parsed as Record<string, unknown>);
      }
    } catch {
      // Non-JSON sample; user can fill fields directly
    }
  }

  const guessed = guessBindingsFromPaths(discoveredPaths, classUid);
  const defaultBindings: ForgeFieldBinding[] =
    guessed.bindings.length > 0
      ? guessed.bindings
      : [
          {
            target_path: classUid === 3002 ? 'user.name' : 'actor.user.name',
            transform: { op: 'path', segments: ['user'] },
            omit_if_empty: true,
          },
          {
            target_path: 'src_endpoint.ip',
            transform: { op: 'ip_guard', input: { op: 'path', segments: ['src_ip'] } },
            omit_if_empty: true,
          },
          {
            target_path: 'service.name',
            transform: { op: 'constant', value: sourceType },
            omit_if_empty: true,
          },
        ];

  const rawFormat = profile?.profile.format;
  const formatObj: { kind: 'csv'; headers: string[] } | { kind: string } =
    typeof rawFormat === 'string'
      ? { kind: rawFormat }
      : rawFormat && typeof rawFormat === 'object' && 'kind' in rawFormat
        ? rawFormat
        : { kind: 'json' };

  return {
    parser_name: parserName,
    source_type: sourceType,
    vendor_name: sourceType
      .split('_')
      .map((p) => (p ? p[0].toUpperCase() + p.slice(1) : ''))
      .join(' '),
    product_name: sourceType
      .split('_')
      .map((p) => (p ? p[0].toUpperCase() + p.slice(1) : ''))
      .join(' '),
    ocsf_version: profile?.ocsf_version || '1.10.0',
    framing: {
      envelope: profile?.profile.envelope || 'none',
      format: formatObj,
      regex_templates: [],
    },
    router: {
      discriminator_path: null,
      branches: [
        {
          name: 'default',
          match_values: [],
          class_uid: classUid,
          class_name: className,
          category_uid: categoryUid,
          category_name: categoryName,
          activity: {
            kind: 'constant',
            activity_id: matchedFallback?.activities[0]?.id ?? 1,
            activity_name: matchedFallback?.activities[0]?.name ?? 'Logon',
          },
          time: guessed.time ?? null,
          status: null,
          severity_source: null,
          bindings: defaultBindings,
          explicit_profiles: [],
        },
      ],
    },
    golden_samples: [],
  };
}

function pct(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0.0%';
  return `${(ratio * 100).toFixed(1)}%`;
}

function CompileGatePill({ label, ok }: { label: string; ok: boolean }) {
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

function CompiledVrlViewer({ vrl }: { vrl: string }) {
  const highlighted = useVrlHighlight(vrl);
  const lines = useMemo(() => (vrl ? vrl.split('\n') : []), [vrl]);
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    if (!vrl || !navigator.clipboard) return;
    void navigator.clipboard.writeText(vrl).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  if (!vrl.trim()) {
    return (
      <div className="rounded border border-border bg-background/60 px-3 py-4 font-mono text-[11px] text-muted-foreground">
        Click <strong>Compile &amp; Preview</strong> to generate <Term id="vrl">VRL</Term> from the recipe.
      </div>
    );
  }

  return (
    <div className="rounded border border-border bg-background overflow-hidden" data-testid="easy-mode-compiled-vrl">
      <div className="flex items-center justify-between px-2.5 py-1.5 border-b border-border bg-card/60">
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          Compiled <Term id="vrl">VRL</Term> (read-only · {lines.length} lines)
        </span>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-6 px-2 text-[10px] font-mono"
          onClick={handleCopy}
        >
          {copied ? <Check className="w-3 h-3 mr-1" strokeWidth={1.5} /> : <Copy className="w-3 h-3 mr-1" strokeWidth={1.5} />}
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
      <div className="max-h-72 overflow-auto p-2 font-mono text-[11px] leading-[1.45]">
        {lines.map((line, idx) => (
          <div key={idx} className="flex gap-3">
            <span className="select-none text-right w-7 shrink-0 text-muted-foreground/50 tabular-nums">
              {idx + 1}
            </span>
            <span className="whitespace-pre text-foreground">
              <VrlLine segments={highlighted[idx]} text={line} />
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export interface EasyModeParserEditorProps {
  ir: ForgeParserIr;
  recipeYaml: string;
  compiledVrl: string;
  parserYaml: string;
  autoNormalize: boolean;
  samples: string[];
  profiledFieldPaths: string[];
  verification: ForgeVerificationReport | null;
  previews: ForgeCompileIrPreview[];
  compiling: boolean;
  compileError: string | null;
  dirty?: boolean;
  onIrChange: (next: ForgeParserIr) => void;
  onRecipeYamlChange: (next: string) => void;
  onAutoNormalizeChange: (next: boolean) => void;
  onParserYamlChange: (next: string) => void;
  onCompileFromIr: (overrideIr?: ForgeParserIr, overrideAutoNormalize?: boolean) => void;
  onCompileFromRecipeYaml: (overrideYaml?: string) => void;
  onCloseEasyMode?: () => void;
}

export function EasyModeParserEditor({
  ir,
  recipeYaml,
  compiledVrl,
  parserYaml,
  autoNormalize,
  samples,
  profiledFieldPaths,
  verification,
  previews,
  compiling,
  compileError,
  dirty = false,
  onIrChange,
  onRecipeYamlChange,
  onAutoNormalizeChange,
  onParserYamlChange,
  onCompileFromIr,
  onCompileFromRecipeYaml,
  onCloseEasyMode,
}: EasyModeParserEditorProps) {
  const idPrefix = useId();
  const [activeTab, setActiveTab] = useState<EasyModeTab>('visual');
  const [activeBranchIdx, setActiveBranchIdx] = useState(0);
  const [previewIdx, setPreviewIdx] = useState(0);
  const [rawYamlDetached, setRawYamlDetached] = useState(false);

  const safeBranchIdx = Math.min(activeBranchIdx, Math.max(0, ir.router.branches.length - 1));
  const branch: ForgeBranchSpec | undefined = ir.router.branches[safeBranchIdx];

  const schemaCatalogQuery = useQuery({
    queryKey: ['parsers-forge-schema-catalog'],
    queryFn: () => api.parsersForge.schemaCatalog(),
    staleTime: 300_000,
    retry: false,
  });

  const classSchemaQuery = useQuery({
    queryKey: ['parsers-forge-schema-class', branch?.class_uid ?? 3002],
    queryFn: () => api.parsersForge.classSchema(branch!.class_uid),
    enabled: branch !== undefined && branch.class_uid > 0,
    staleTime: 300_000,
    retry: false,
  });

  const catalogClasses = schemaCatalogQuery.data?.classes?.length
    ? schemaCatalogQuery.data.classes
    : FALLBACK_CLASSES;
  const envelopeOptions = schemaCatalogQuery.data?.envelopes?.length
    ? schemaCatalogQuery.data.envelopes
    : FALLBACK_ENVELOPES;
  const formatOptions = schemaCatalogQuery.data?.formats?.length
    ? schemaCatalogQuery.data.formats
    : FALLBACK_FORMATS;

  const selectedClassMeta = useMemo(
    () => catalogClasses.find((c) => c.class_uid === branch?.class_uid),
    [catalogClasses, branch?.class_uid],
  );

  const activities = classSchemaQuery.data?.activities?.length
    ? classSchemaQuery.data.activities
    : selectedClassMeta?.activities ?? [{ id: 1, name: 'Logon' }];

  const classFields: ForgeSchemaFieldInfo[] = classSchemaQuery.data?.fields ?? [];
  const fieldByPath = useMemo(() => {
    const map = new Map<string, ForgeSchemaFieldInfo>();
    for (const f of classFields) {
      map.set(f.path, f);
    }
    return map;
  }, [classFields]);

  // Combine profiled fields with leaf keys from the first JSON sample for autocomplete
  const sourceFieldSuggestions = useMemo(() => {
    const set = new Set<string>(profiledFieldPaths);
    if (samples.length > 0) {
      try {
        const parsed = JSON.parse(samples[0]);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const p of collectJsonLeafPaths(parsed as Record<string, unknown>)) {
            set.add(p);
          }
        }
      } catch {
        // Ignore non-JSON sample
      }
    }
    return Array.from(set).sort();
  }, [profiledFieldPaths, samples]);

  const updateBranch = (updater: (b: ForgeBranchSpec) => ForgeBranchSpec) => {
    const nextBranches = ir.router.branches.map((b, i) => (i === safeBranchIdx ? updater(b) : b));
    onIrChange({
      ...ir,
      router: {
        ...ir.router,
        branches: nextBranches,
      },
    });
  };

  const handleClassChange = (nextClassUid: number) => {
    const meta = catalogClasses.find((c) => c.class_uid === nextClassUid);
    const defaultAct = meta?.activities?.[0] ?? { id: 1, name: 'Other' };
    updateBranch((b) => ({
      ...b,
      class_uid: nextClassUid,
      class_name: meta?.class_name ?? b.class_name,
      category_uid: meta?.category_uid ?? b.category_uid,
      category_name: meta?.category_name ?? b.category_name,
      activity:
        b.activity.kind === 'constant'
          ? { kind: 'constant', activity_id: defaultAct.id, activity_name: defaultAct.name }
          : b.activity,
    }));
  };

  const handleActivityChange = (nextActivityId: number) => {
    const act = activities.find((a) => a.id === nextActivityId);
    updateBranch((b) => ({
      ...b,
      activity: {
        kind: 'constant',
        activity_id: nextActivityId,
        activity_name: act?.name ?? 'Other',
      },
    }));
  };

  const handleAddBranch = () => {
    const nextIdx = ir.router.branches.length;
    const nextBranch: ForgeBranchSpec = {
      name: `branch_${nextIdx + 1}`,
      match_values: [],
      class_uid: 4001,
      class_name: 'Network Activity',
      category_uid: 4,
      category_name: 'Network Activity',
      activity: { kind: 'constant', activity_id: 6, activity_name: 'Traffic' },
      time: branch?.time ?? null,
      status: null,
      severity_source: null,
      bindings: [],
      explicit_profiles: [],
    };
    onIrChange({
      ...ir,
      router: {
        discriminator_path: ir.router.discriminator_path ?? ['event_type'],
        branches: [...ir.router.branches, nextBranch],
      },
    });
    setActiveBranchIdx(nextIdx);
  };

  const handleRemoveBranch = (idx: number) => {
    if (ir.router.branches.length <= 1) return;
    const nextBranches = ir.router.branches.filter((_, i) => i !== idx);
    onIrChange({
      ...ir,
      router: {
        discriminator_path: nextBranches.length === 1 ? null : ir.router.discriminator_path,
        branches: nextBranches,
      },
    });
    setActiveBranchIdx(Math.max(0, Math.min(safeBranchIdx, nextBranches.length - 1)));
  };

  const handleAddBinding = (targetPath = '') => {
    updateBranch((b) => ({
      ...b,
      bindings: [
        ...b.bindings,
        {
          target_path: targetPath,
          transform: { op: 'path', segments: [sourceFieldSuggestions[0] || 'field'] },
          omit_if_empty: true,
        },
      ],
    }));
  };

  const handleUpdateBinding = (rowIdx: number, updater: (binding: ForgeFieldBinding) => ForgeFieldBinding) => {
    updateBranch((b) => ({
      ...b,
      bindings: b.bindings.map((binding, i) => (i === rowIdx ? updater(binding) : binding)),
    }));
  };

  const handleRemoveBinding = (rowIdx: number) => {
    updateBranch((b) => ({
      ...b,
      bindings: b.bindings.filter((_, i) => i !== rowIdx),
    }));
  };

  const timeSourceExpr = useMemo(() => {
    if (!branch?.time) return '';
    const info = inspectTransform(branch.time);
    return info.kind === 'complex' ? info.sourceExpr : info.sourceExpr;
  }, [branch?.time]);

  const safePreviewIdx = Math.min(previewIdx, Math.max(0, previews.length - 1));
  const activePreview = previews[safePreviewIdx];

  const sourceListId = `${idPrefix}-source-fields`;
  const targetListId = `${idPrefix}-ocsf-targets`;

  const formatKind = typeof ir.framing.format === 'string' ? ir.framing.format : ir.framing.format.kind;

  // Quick suggestions for common unmapped fields on the current class
  const mappedTargets = useMemo(
    () => new Set((branch?.bindings ?? []).map((b) => b.target_path)),
    [branch?.bindings],
  );
  const quickAddFields = useMemo(() => {
    return classFields
      .filter((f) => (f.requirement === 'required' || f.requirement === 'recommended') && !mappedTargets.has(f.path))
      .filter((f) => !['class_uid', 'category_uid', 'activity_id', 'type_uid', 'severity_id', 'time', 'metadata.version'].includes(f.path))
      .slice(0, 6);
  }, [classFields, mappedTargets]);

  return (
    <div
      className="rounded-md border border-border bg-background/80 overflow-hidden"
      data-testid="easy-mode-parser-editor"
    >
      {/* Top Bar: Mode Title + Tabs + Compile Action */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 pt-2 border-b border-border bg-card/50">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-1.5 pb-2">
            <SlidersHorizontal className="w-3.5 h-3.5 text-primary shrink-0" strokeWidth={1.5} />
            <span className="text-[12px] font-medium text-foreground">Easy Mode Mapper</span>
            <span className="font-mono text-[10px] text-muted-foreground">
              (<Term id="ocsf">OCSF</Term> {ir.ocsf_version})
            </span>
          </div>

          <div role="tablist" aria-label="Parser editor view" className="flex items-center gap-1">
            <button
              type="button"
              role="tab"
              id={`${idPrefix}-tab-visual`}
              aria-selected={activeTab === 'visual'}
              aria-controls={`${idPrefix}-panel-visual`}
              onClick={() => setActiveTab('visual')}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 pb-2 pt-1 font-mono text-[11px] border-b-2 transition-colors',
                activeTab === 'visual'
                  ? 'border-primary text-foreground font-medium'
                  : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              <Table2 className="w-3 h-3" strokeWidth={1.5} />
              Visual Mapper
            </button>
            <button
              type="button"
              role="tab"
              id={`${idPrefix}-tab-recipe`}
              aria-selected={activeTab === 'recipe'}
              aria-controls={`${idPrefix}-panel-recipe`}
              onClick={() => setActiveTab('recipe')}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 pb-2 pt-1 font-mono text-[11px] border-b-2 transition-colors',
                activeTab === 'recipe'
                  ? 'border-primary text-foreground font-medium'
                  : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              <FileCode2 className="w-3 h-3" strokeWidth={1.5} />
              Recipe YAML
            </button>
            <button
              type="button"
              role="tab"
              id={`${idPrefix}-tab-compiled`}
              aria-selected={activeTab === 'compiled'}
              aria-controls={`${idPrefix}-panel-compiled`}
              onClick={() => setActiveTab('compiled')}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 pb-2 pt-1 font-mono text-[11px] border-b-2 transition-colors',
                activeTab === 'compiled'
                  ? 'border-primary text-foreground font-medium'
                  : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              <Code2 className="w-3 h-3" strokeWidth={1.5} />
              Compiled <Term id="vrl">VRL</Term>
            </button>
          </div>
        </div>

        <div className="flex items-center gap-2 pb-1.5">
          {dirty && (
            <span className="font-mono text-[10px] text-amber-700 dark:text-amber-400">
              unsynced edits
            </span>
          )}
          <label
            htmlFor={`${idPrefix}-auto-normalize`}
            className="inline-flex items-center gap-1.5 cursor-pointer select-none font-mono text-[10.5px] text-muted-foreground hover:text-foreground"
            title="Automatically derive OCSF enum labels and profiles, cast scalar types, and move leftover fields into unmapped after VRL executes."
          >
            <Checkbox
              id={`${idPrefix}-auto-normalize`}
              checked={autoNormalize}
              onCheckedChange={(checked) => onAutoNormalizeChange(checked === true)}
              className="h-3.5 w-3.5"
              data-testid="easy-mode-auto-normalize"
            />
            <span>Auto-normalize</span>
          </label>
          <Button
            type="button"
            size="sm"
            className="h-6 px-2.5 text-[11px] font-mono"
            disabled={compiling}
            onClick={() =>
              activeTab === 'recipe' ? onCompileFromRecipeYaml() : onCompileFromIr()
            }
            data-testid="easy-mode-compile-btn"
          >
            {compiling ? (
              <LoadingIcon className="w-3 h-3 mr-1" />
            ) : (
              <Play className="w-3 h-3 mr-1" strokeWidth={1.5} />
            )}
            Compile &amp; Preview
          </Button>
          {onCloseEasyMode && (
            <button
              type="button"
              onClick={onCloseEasyMode}
              aria-label="Close Easy Mode editor"
              title="Close Easy Mode and return to raw YAML view"
              className="p-1 text-muted-foreground hover:text-foreground rounded"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.5} />
            </button>
          )}
        </div>
      </div>

      {/* Compile Error Banner */}
      {compileError && (
        <div
          role="alert"
          className="px-3 py-2 border-b border-destructive/30 bg-destructive/5 font-mono text-[11px] text-destructive"
          data-testid="easy-mode-compile-error"
        >
          {compileError}
        </div>
      )}

      {/* TAB 1: VISUAL MAPPER */}
      {activeTab === 'visual' && branch && (
        <div
          id={`${idPrefix}-panel-visual`}
          role="tabpanel"
          aria-labelledby={`${idPrefix}-tab-visual`}
          className="p-3 space-y-3"
        >
          {/* Metadata & Wire Framing */}
          <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-parser-name`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Parser name
              </label>
              <Input
                id={`${idPrefix}-parser-name`}
                value={ir.parser_name}
                onChange={(e) => onIrChange({ ...ir, parser_name: e.target.value })}
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                className="h-7 font-mono text-[11px]"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-source-type`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Source type
              </label>
              <Input
                id={`${idPrefix}-source-type`}
                value={ir.source_type}
                onChange={(e) => onIrChange({ ...ir, source_type: e.target.value })}
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                className="h-7 font-mono text-[11px]"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-vendor`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Vendor
              </label>
              <Input
                id={`${idPrefix}-vendor`}
                value={ir.vendor_name}
                onChange={(e) => onIrChange({ ...ir, vendor_name: e.target.value })}
                className="h-7 font-mono text-[11px]"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-product`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Product
              </label>
              <Input
                id={`${idPrefix}-product`}
                value={ir.product_name}
                onChange={(e) => onIrChange({ ...ir, product_name: e.target.value })}
                className="h-7 font-mono text-[11px]"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-envelope`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Envelope
              </label>
              <select
                id={`${idPrefix}-envelope`}
                value={ir.framing.envelope}
                onChange={(e) =>
                  onIrChange({
                    ...ir,
                    framing: { ...ir.framing, envelope: e.target.value },
                  })
                }
                className="w-full h-7 rounded-md border border-border bg-background px-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
              >
                {envelopeOptions.map((env) => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <label
                htmlFor={`${idPrefix}-format`}
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Format
              </label>
              <select
                id={`${idPrefix}-format`}
                value={formatKind}
                onChange={(e) =>
                  onIrChange({
                    ...ir,
                    framing: {
                      ...ir.framing,
                      format:
                        e.target.value === 'csv'
                          ? { kind: 'csv', headers: [] }
                          : { kind: e.target.value },
                    },
                  })
                }
                className="w-full h-7 rounded-md border border-border bg-background px-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
              >
                {formatOptions.map((fmt) => (
                  <option key={fmt} value={fmt}>
                    {fmt}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Branch Switcher & Class / Activity / Timestamp */}
          <div className="rounded border border-border bg-card/30 p-2.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  Branches
                </span>
                {ir.router.branches.map((b, idx) => (
                  <div
                    key={`${b.name}-${idx}`}
                    className={cn(
                      'inline-flex items-center rounded border font-mono text-[10.5px]',
                      idx === safeBranchIdx
                        ? 'border-primary bg-primary/10 text-foreground font-medium'
                        : 'border-border bg-background text-muted-foreground',
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => setActiveBranchIdx(idx)}
                      className="px-2 py-0.5"
                    >
                      {b.name} ({b.class_uid})
                    </button>
                    {ir.router.branches.length > 1 && (
                      <button
                        type="button"
                        onClick={() => handleRemoveBranch(idx)}
                        aria-label={`Remove branch ${b.name}`}
                        className="px-1 py-0.5 border-l border-border/60 text-muted-foreground hover:text-destructive"
                      >
                        <X className="w-2.5 h-2.5" strokeWidth={1.5} />
                      </button>
                    )}
                  </div>
                ))}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-6 px-2 text-[10px] font-mono"
                  onClick={handleAddBranch}
                >
                  <Plus className="w-3 h-3 mr-0.5" strokeWidth={1.5} />
                  Branch
                </Button>
              </div>

              {ir.router.branches.length > 1 && (
                <div className="flex items-center gap-2">
                  <label
                    htmlFor={`${idPrefix}-discriminator`}
                    className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                  >
                    Route by field
                  </label>
                  <Input
                    id={`${idPrefix}-discriminator`}
                    value={(ir.router.discriminator_path ?? []).join('.')}
                    onChange={(e) => {
                      const raw = e.target.value;
                      const segs = dottedToSegments(raw, true);
                      onIrChange({
                        ...ir,
                        router: {
                          ...ir.router,
                          discriminator_path: segs.length > 0 ? segs : null,
                        },
                      });
                    }}
                    placeholder="event_id"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    className="h-6 w-36 font-mono text-[10.5px]"
                  />
                </div>
              )}
            </div>

            <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-4">
              <div className="space-y-1">
                <label
                  htmlFor={`${idPrefix}-branch-class`}
                  className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                >
                  OCSF class
                </label>
                <select
                  id={`${idPrefix}-branch-class`}
                  value={branch.class_uid}
                  onChange={(e) => handleClassChange(Number(e.target.value))}
                  className="w-full h-7 rounded-md border border-border bg-background px-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
                  data-testid="easy-mode-class-select"
                >
                  {catalogClasses.map((cls) => (
                    <option key={cls.class_uid} value={cls.class_uid}>
                      {cls.class_uid} · {cls.class_name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor={`${idPrefix}-branch-activity`}
                  className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                >
                  Activity
                </label>
                {branch.activity.kind === 'constant' ? (
                  <select
                    id={`${idPrefix}-branch-activity`}
                    value={branch.activity.activity_id}
                    onChange={(e) => handleActivityChange(Number(e.target.value))}
                    className="w-full h-7 rounded-md border border-border bg-background px-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
                    data-testid="easy-mode-activity-select"
                  >
                    {activities.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.id} · {a.name}
                      </option>
                    ))}
                  </select>
                ) : (
                  <div className="h-7 flex items-center px-2 rounded-md border border-border bg-muted/40 font-mono text-[10.5px] text-muted-foreground">
                    Mapped activity (edit in Recipe YAML)
                  </div>
                )}
              </div>

              <div className="space-y-1">
                <label
                  htmlFor={`${idPrefix}-branch-time`}
                  className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                >
                  Timestamp field
                </label>
                <Input
                  id={`${idPrefix}-branch-time`}
                  list={sourceListId}
                  value={timeSourceExpr}
                  onChange={(e) => {
                    const val = e.target.value;
                    updateBranch((b) => ({
                      ...b,
                      time: val.trim()
                        ? {
                            op: 'parse_timestamp',
                            input: { op: 'path', segments: dottedToSegments(val, true) },
                            format_hint: null,
                          }
                        : null,
                    }));
                  }}
                  placeholder="e.g. ts or timestamp"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  className="h-7 font-mono text-[11px]"
                />
              </div>

              {ir.router.branches.length > 1 && (
                <div className="space-y-1">
                  <label
                    htmlFor={`${idPrefix}-branch-match`}
                    className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                  >
                    Match values (comma-sep)
                  </label>
                  <Input
                    id={`${idPrefix}-branch-match`}
                    value={(branch.match_values ?? []).join(', ')}
                    onChange={(e) =>
                      updateBranch((b) => ({
                        ...b,
                        match_values: e.target.value
                          .split(',')
                          .map((v) => v.trim())
                          .filter((v) => v.length > 0),
                      }))
                    }
                    placeholder="blank = default"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    className="h-7 font-mono text-[11px]"
                  />
                </div>
              )}
            </div>

            {/* Field Mappings Table */}
            <div className="rounded border border-border bg-background overflow-x-auto">
              <table className="w-full text-[11px]" data-testid="easy-mode-bindings-table">
                <thead>
                  <tr className="border-b border-border bg-card/60 text-left font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="py-1.5 px-2.5 font-medium w-[30%]">Source field / value</th>
                    <th className="py-1.5 px-2.5 font-medium w-[22%]">Transform</th>
                    <th className="py-1.5 px-2.5 font-medium w-[36%]">OCSF target path</th>
                    <th className="py-1.5 px-2 font-medium text-center w-[8%]">Omit</th>
                    <th className="py-1.5 px-2 font-medium text-right w-[4%]">
                      <span className="sr-only">Remove</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {branch.bindings.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-3 px-2.5 font-mono text-[10.5px] text-muted-foreground">
                        No field mappings yet. Click <strong>Add mapping</strong> below — auto-normalize will place
                        any leftover keys in <Term id="unmapped-field">unmapped</Term>.
                      </td>
                    </tr>
                  ) : (
                    branch.bindings.map((binding, idx) => {
                      const parsed = inspectTransform(binding.transform);
                      const targetMeta = fieldByPath.get(binding.target_path);
                      return (
                        <tr
                          key={idx}
                          className="border-b border-border/60 last:border-b-0 hover:bg-muted/15"
                          data-testid={`easy-mode-binding-row-${idx}`}
                        >
                          <td className="py-1 px-2">
                            {parsed.kind === 'complex' ? (
                              <span
                                className="inline-block font-mono text-[10.5px] text-muted-foreground truncate max-w-[220px]"
                                title={parsed.summary}
                              >
                                {parsed.summary}
                              </span>
                            ) : (
                              <input
                                type="text"
                                aria-label={`Source field row ${idx + 1}`}
                                list={parsed.kind === 'constant' ? undefined : sourceListId}
                                value={parsed.sourceExpr}
                                onChange={(e) =>
                                  handleUpdateBinding(idx, (b) => ({
                                    ...b,
                                    transform: buildSimpleTransform(
                                      parsed.kind as SimpleTransformKind,
                                      e.target.value,
                                      true,
                                    ),
                                  }))
                                }
                                placeholder={parsed.kind === 'constant' ? 'literal value' : 'e.g. src_ip'}
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                className="w-full h-6 rounded border border-border bg-background px-1.5 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
                              />
                            )}
                          </td>
                          <td className="py-1 px-2">
                            {parsed.kind === 'complex' ? (
                              <span className="inline-flex px-1.5 py-0.5 rounded border border-border bg-muted/40 font-mono text-[10px] text-muted-foreground">
                                {binding.transform.op}
                              </span>
                            ) : (
                              <select
                                aria-label={`Transform row ${idx + 1}`}
                                value={parsed.kind}
                                onChange={(e) =>
                                  handleUpdateBinding(idx, (b) => ({
                                    ...b,
                                    transform: buildSimpleTransform(
                                      e.target.value as SimpleTransformKind,
                                      parsed.sourceExpr,
                                    ),
                                  }))
                                }
                                className="w-full h-6 rounded border border-border bg-background px-1.5 font-mono text-[10.5px] text-foreground focus:outline-none focus:border-primary"
                              >
                                {SIMPLE_TRANSFORM_OPTIONS.map((opt) => (
                                  <option key={opt.value} value={opt.value}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                            )}
                          </td>
                          <td className="py-1 px-2">
                            <div className="flex items-center gap-1.5">
                              <input
                                type="text"
                                aria-label={`OCSF target row ${idx + 1}`}
                                list={targetListId}
                                value={binding.target_path}
                                onChange={(e) =>
                                  handleUpdateBinding(idx, (b) => ({
                                    ...b,
                                    target_path: e.target.value,
                                  }))
                                }
                                placeholder="e.g. src_endpoint.ip"
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                className="flex-1 min-w-0 h-6 rounded border border-border bg-background px-1.5 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
                              />
                              {targetMeta && (
                                <span
                                  className="shrink-0 font-mono text-[9.5px] px-1 py-px rounded border border-border bg-muted/40 text-muted-foreground"
                                  title={`${targetMeta.type_name} (${targetMeta.requirement})`}
                                >
                                  {targetMeta.type_name}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-1 px-2 text-center">
                            <Checkbox
                              aria-label={`Omit if empty row ${idx + 1}`}
                              checked={binding.omit_if_empty !== false}
                              onCheckedChange={(checked) =>
                                handleUpdateBinding(idx, (b) => ({
                                  ...b,
                                  omit_if_empty: checked === true,
                                }))
                              }
                              className="h-3.5 w-3.5"
                            />
                          </td>
                          <td className="py-1 px-2 text-right">
                            <button
                              type="button"
                              aria-label={`Remove mapping row ${idx + 1}`}
                              onClick={() => handleRemoveBinding(idx)}
                              className="p-0.5 text-muted-foreground hover:text-destructive rounded"
                            >
                              <Trash2 className="w-3 h-3" strokeWidth={1.5} />
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>

              <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 border-t border-border bg-card/40">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-6 px-2 text-[10.5px] font-mono"
                  onClick={() => handleAddBinding()}
                  data-testid="easy-mode-add-binding"
                >
                  <Plus className="w-3 h-3 mr-1" strokeWidth={1.5} />
                  Add mapping
                </Button>

                {quickAddFields.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="font-mono text-[9.5px] text-muted-foreground">Quick add:</span>
                    {quickAddFields.map((f) => (
                      <button
                        key={f.path}
                        type="button"
                        onClick={() => handleAddBinding(f.path)}
                        className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-border bg-background text-muted-foreground hover:text-foreground hover:border-primary/50"
                        title={`Add ${f.path} (${f.type_name}, ${f.requirement})`}
                      >
                        + {f.path}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          <datalist id={sourceListId}>
            {sourceFieldSuggestions.map((p) => (
              <option key={p} value={p} />
            ))}
          </datalist>
          <datalist id={targetListId}>
            {classFields.map((f) => (
              <option key={f.path} value={f.path}>
                {f.type_name} · {f.requirement}
              </option>
            ))}
          </datalist>
        </div>
      )}

      {/* TAB 2: RECIPE YAML */}
      {activeTab === 'recipe' && (
        <div
          id={`${idPrefix}-panel-recipe`}
          role="tabpanel"
          aria-labelledby={`${idPrefix}-tab-recipe`}
          className="p-3 space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor={`${idPrefix}-recipe-yaml`}
              className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              Concise Recipe YAML (compiles cleanly to Visual Mapper &amp; VRL)
            </label>
            <span className="font-mono text-[10px] text-muted-foreground">
              Syntax: <code>lower(x)</code> · <code>ip(x)</code> · <code>int(x)</code> · <code>timestamp(x)</code> · <code>coalesce(a, b)</code>
            </span>
          </div>
          <textarea
            id={`${idPrefix}-recipe-yaml`}
            aria-label="Recipe YAML"
            rows={12}
            value={recipeYaml}
            onChange={(e) => onRecipeYamlChange(e.target.value)}
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck={false}
            placeholder="Click Compile & Preview to render Recipe YAML, or paste a concise recipe here..."
            className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
          />
        </div>
      )}

      {/* TAB 3: COMPILED VRL & DETACHABLE RAW YAML */}
      {activeTab === 'compiled' && (
        <div
          id={`${idPrefix}-panel-compiled`}
          role="tabpanel"
          aria-labelledby={`${idPrefix}-tab-compiled`}
          className="p-3 space-y-3"
        >
          <CompiledVrlViewer vrl={compiledVrl} />

          <div className="rounded border border-border bg-card/30 p-2.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Generated parser.yaml (promoted artifact)
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-6 px-2 text-[10px] font-mono"
                onClick={() => setRawYamlDetached((v) => !v)}
              >
                {rawYamlDetached ? 'Lock parser.yaml' : 'Detach & edit raw parser.yaml'}
              </Button>
            </div>
            {rawYamlDetached ? (
              <textarea
                aria-label="Parser YAML"
                rows={8}
                value={parserYaml}
                onChange={(e) => onParserYamlChange(e.target.value)}
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground focus:outline-none focus:border-primary"
              />
            ) : (
              <CodeBlock
                language={parserYaml ? 'yaml' : 'text'}
                code={parserYaml || 'Compile to render parser.yaml...'}
                copyable={Boolean(parserYaml)}
                maxHeightClassName="max-h-48"
              />
            )}
          </div>
        </div>
      )}

      {/* Live 5-Gate Verification + Side-by-Side Raw -> Normalized OCSF Preview */}
      {(verification || previews.length > 0) && (
        <div
          className="border-t border-border bg-card/20 p-3 space-y-2.5"
          data-testid="easy-mode-preview-section"
        >
          {verification && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className={cn(
                    'font-mono text-[10px] font-semibold uppercase tracking-[0.08em] px-1.5 py-0.5 rounded border',
                    verification.passed
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25'
                      : 'bg-destructive/10 text-destructive border-destructive/30',
                  )}
                >
                  {verification.passed ? '5-Gate Pass' : '5-Gate Failed'}
                </span>
                <CompileGatePill label="G1 Compile" ok={verification.gate1_compile_ok} />
                <CompileGatePill label="G2 Runtime" ok={verification.gate2_runtime_ok} />
                <CompileGatePill label="G3 Contract" ok={verification.gate3_contract_ok} />
                <CompileGatePill label="G4 Linter" ok={verification.gate4_linter_ok} />
                <CompileGatePill label="G5 Coverage" ok={verification.gate5_coverage_ok} />
              </div>
              <div className="flex flex-wrap items-center gap-x-3 font-mono text-[10.5px] text-muted-foreground tabular-nums">
                <span>
                  parsed <strong className="text-foreground">{verification.samples_parsed_ok}/{verification.samples_tested}</strong>
                </span>
                <span>
                  coverage <strong className="text-foreground">{pct(verification.entity_coverage_score)}</strong>
                </span>
                <span>
                  unmapped <strong className="text-foreground">{pct(verification.unmapped_ratio)}</strong>
                </span>
              </div>
            </div>
          )}

          {verification && verification.errors.length > 0 && (
            <ul className="space-y-0.5 rounded border border-destructive/30 bg-destructive/5 px-2.5 py-1.5">
              {verification.errors.map((err, i) => (
                <li key={`${err.code}-${i}`} className="font-mono text-[10.5px] text-destructive">
                  [{err.gate} · {err.code}] {err.attribute_path ? `${err.attribute_path}: ` : ''}
                  {err.message}
                  {err.suggestion ? ` — ${err.suggestion}` : ''}
                </li>
              ))}
            </ul>
          )}

          {activePreview && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                    Live Normalized Preview
                  </span>
                  {previews.length > 1 && (
                    <div className="inline-flex items-center gap-1">
                      {previews.map((_, idx) => (
                        <button
                          key={idx}
                          type="button"
                          onClick={() => setPreviewIdx(idx)}
                          className={cn(
                            'px-1.5 py-0.5 rounded border font-mono text-[10px] tabular-nums',
                            idx === safePreviewIdx
                              ? 'border-primary bg-primary/10 text-foreground'
                              : 'border-border bg-background text-muted-foreground',
                          )}
                        >
                          #{idx + 1}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {activePreview.normalization && (
                  <div
                    className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] tabular-nums"
                    data-testid="easy-mode-norm-badges"
                  >
                    {(activePreview.normalization.derived_fields?.length ?? 0) > 0 && (
                      <span
                        className="px-1.5 py-0.5 rounded border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                        title={`Auto-derived: ${activePreview.normalization.derived_fields.join(', ')}`}
                      >
                        +{activePreview.normalization.derived_fields.length} derived
                      </span>
                    )}
                    {(activePreview.normalization.cast_fields?.length ?? 0) > 0 && (
                      <span
                        className="px-1.5 py-0.5 rounded border border-border bg-background text-foreground"
                        title={`Auto-cast: ${activePreview.normalization.cast_fields.join(', ')}`}
                      >
                        ~{activePreview.normalization.cast_fields.length} cast
                      </span>
                    )}
                    {(activePreview.normalization.spilled_to_unmapped?.length ?? 0) > 0 && (
                      <span
                        className="px-1.5 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                        title={`Moved to unmapped: ${activePreview.normalization.spilled_to_unmapped.join(', ')}`}
                      >
                        {activePreview.normalization.spilled_to_unmapped.length} -&gt; unmapped
                      </span>
                    )}
                    {(activePreview.normalization.added_profiles?.length ?? 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded border border-border bg-background text-muted-foreground">
                        profiles: {activePreview.normalization.added_profiles.join(', ')}
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div className="grid gap-2 lg:grid-cols-2">
                <div className="rounded border border-border bg-background overflow-hidden">
                  <div className="px-2 py-1 border-b border-border bg-card/50 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                    Raw sample
                  </div>
                  <CodeBlock
                    language={detectCodeLanguage(activePreview.raw)}
                    code={activePreview.raw}
                    copyable
                    borderless
                    maxHeightClassName="max-h-56"
                  />
                </div>
                <div className="rounded border border-border bg-background overflow-hidden">
                  <div className="px-2 py-1 border-b border-border bg-card/50 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                    Normalized OCSF output
                  </div>
                  {activePreview.error ? (
                    <pre className="p-2 font-mono text-[10.5px] text-destructive overflow-auto max-h-56 whitespace-pre-wrap">
                      {activePreview.error}
                    </pre>
                  ) : (
                    <CodeBlock
                      language="json"
                      value={activePreview.ocsf}
                      copyable
                      borderless
                      maxHeightClassName="max-h-56"
                      data-testid="easy-mode-preview-ocsf"
                    />
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

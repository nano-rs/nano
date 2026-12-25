// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ChevronDown,
  ChevronRight,
  Plus,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { api } from '@/lib/api';
import type {
  BaselineDefinitionItem,
  BaselineDefinitionMode,
  BaselineDefinitionSpec,
  BaselineNormalizer,
  BaselineWhereClause,
  BaselineWhereOp,
  CreateBaselineDefinitionRequest,
  UpdateBaselineDefinitionRequest,
} from '@/lib/api/baselines';
import { Checkbox } from '@/components/ui/checkbox';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Term } from '@/components/ui/term';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { toSnakeCase } from '@/lib/detection-metadata';
import { cn } from '@/lib/utils';
import { FAMILY_OPTIONS } from './helpers';

export interface BaselineDefinitionFormSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** When set (origin === 'custom'), opens the sheet in edit mode. */
  editing?: BaselineDefinitionItem | null;
  /** When set in create mode (e.g. "Clone as custom"), pre-fills fields with a new custom slug. */
  cloneFrom?: BaselineDefinitionItem | null;
  onSaved?: (saved: BaselineDefinitionItem) => void;
}

const SLUG_REGEX = /^[a-z][a-z0-9_]{1,63}$/;
const FORBIDDEN_CLASS_UIDS = new Set([2004, 2099]);

const FORM_FAMILY_OPTIONS = FAMILY_OPTIONS.filter((opt) => opt.value !== 'all');

const MODE_OPTIONS: Array<{ value: BaselineDefinitionMode; label: string; hint: string }> = [
  { value: 'categorical', label: 'Categorical (X → Y)', hint: 'Novel subject-to-object pair' },
  { value: 'cardinality', label: 'Cardinality fan-out', hint: 'Distinct objects per subject' },
  { value: 'rate_burst', label: 'Rate burst', hint: 'Sudden event rate spike' },
  { value: 'volume', label: 'Volume spike', hint: 'Numeric metric spike (e.g. bytes)' },
];

const NORMALIZER_OPTIONS: Array<{ value: BaselineNormalizer; label: string }> = [
  { value: 'lower', label: 'lower' },
  { value: 'trim', label: 'trim' },
  { value: 'basename', label: 'basename' },
  { value: 'registered_domain', label: 'registered_domain' },
  { value: 'cmdline_skeleton', label: 'cmdline_skeleton' },
  { value: 'route_template', label: 'route_template' },
  { value: 'public_ip', label: 'public_ip' },
  { value: 'none', label: 'none' },
];

const WHERE_OP_OPTIONS: Array<{ value: BaselineWhereOp; label: string }> = [
  { value: 'eq', label: 'eq (=)' },
  { value: 'neq', label: 'neq (!=)' },
  { value: 'in', label: 'in (list)' },
  { value: 'not_in', label: 'not_in (list)' },
  { value: 'prefix', label: 'prefix' },
  { value: 'contains', label: 'contains' },
  { value: 'exists', label: 'exists' },
  { value: 'not_exists', label: 'not_exists' },
];

const CURATED_OCSF_CLASSES: Array<{ uid: number; label: string }> = [
  { uid: 1007, label: '1007 Process' },
  { uid: 3002, label: '3002 Auth' },
  { uid: 4001, label: '4001 Network' },
  { uid: 4002, label: '4002 HTTP' },
  { uid: 4003, label: '4003 DNS' },
  { uid: 6003, label: '6003 API' },
  { uid: 1001, label: '1001 File' },
];

const SUBJECT_KIND_SUGGESTIONS = ['user', 'host', 'process', 'ip', 'iam_role', 'service', 'domain'];

interface WhereClauseRow {
  id: string;
  field: string;
  op: BaselineWhereOp;
  valueText: string;
  caseSensitive: boolean;
}

interface FormState {
  name: string;
  slug: string;
  description: string;
  family: string;
  mode: BaselineDefinitionMode;
  privileged: boolean;
  enabled: boolean;
  shadow: boolean;
  classUidsText: string;
  sourceTypesText: string;
  whereClauses: WhereClauseRow[];
  subjectFieldsText: string;
  subjectKind: string;
  subjectNormalizer: BaselineNormalizer;
  objectFieldsText: string;
  objectJoin: string;
  objectNormalizer: BaselineNormalizer;
  metricField: string;
  minActiveDays: string;
  surpriseFloorBits: string;
  fanoutThreshold: string;
  burstMultiplier: string;
  burstFloor: string;
  fleetCommonDamping: boolean;
  maxEdgesPerTenant: string;
}

interface StarterPreset {
  id: string;
  label: string;
  state: Partial<FormState>;
}

const STARTER_PRESETS: StarterPreset[] = [
  {
    id: 'process_domain',
    label: 'Process → Domain',
    state: {
      name: 'Process to external domain',
      slug: 'process_to_external_domain',
      description: 'Alert when a process resolves a domain outside its habitual DNS baseline.',
      family: 'network',
      mode: 'categorical',
      privileged: false,
      classUidsText: '4003',
      sourceTypesText: '',
      whereClauses: [],
      subjectFieldsText: 'actor.process.name, device.hostname',
      subjectKind: 'process',
      subjectNormalizer: 'basename',
      objectFieldsText: 'query.hostname',
      objectJoin: '',
      objectNormalizer: 'registered_domain',
      metricField: '',
      minActiveDays: '3',
      surpriseFloorBits: '6',
      fleetCommonDamping: true,
    },
  },
  {
    id: 'user_saas_resource',
    label: 'User → SaaS Resource',
    state: {
      name: 'User to SaaS API resource',
      slug: 'user_to_saas_api_resource',
      description: 'Track habitual user-to-API operation pairs across cloud and SaaS audit logs.',
      family: 'cloud_iam',
      mode: 'categorical',
      privileged: false,
      classUidsText: '6003',
      sourceTypesText: '',
      whereClauses: [],
      subjectFieldsText: 'actor.user.name, actor.user.uid',
      subjectKind: 'user',
      subjectNormalizer: 'lower',
      objectFieldsText: 'api.service.name, api.operation',
      objectJoin: ':',
      objectNormalizer: 'lower',
      metricField: '',
      minActiveDays: '3',
      surpriseFloorBits: '6',
      fleetCommonDamping: true,
    },
  },
  {
    id: 'host_external_port',
    label: 'Host → External Port',
    state: {
      name: 'Host to external port',
      slug: 'host_to_external_port',
      description: 'Detect hosts initiating outbound network connections to novel destination ports.',
      family: 'network',
      mode: 'categorical',
      privileged: false,
      classUidsText: '4001',
      sourceTypesText: '',
      whereClauses: [
        {
          id: 'preset_port_where_1',
          field: 'dst_endpoint.ip',
          op: 'exists',
          valueText: '',
          caseSensitive: false,
        },
      ],
      subjectFieldsText: 'device.hostname, src_endpoint.ip',
      subjectKind: 'host',
      subjectNormalizer: 'lower',
      objectFieldsText: 'dst_endpoint.port',
      objectJoin: '',
      objectNormalizer: 'none',
      metricField: '',
      minActiveDays: '3',
      surpriseFloorBits: '6',
      fleetCommonDamping: true,
    },
  },
  {
    id: 'data_volume_exfil',
    label: 'Data Volume Exfil',
    state: {
      name: 'Host outbound bytes spike',
      slug: 'host_outbound_bytes_spike',
      description: 'Flag sudden spikes in outbound network transfer volume per host.',
      family: 'network',
      mode: 'volume',
      privileged: false,
      classUidsText: '4001',
      sourceTypesText: '',
      whereClauses: [],
      subjectFieldsText: 'device.hostname, src_endpoint.ip',
      subjectKind: 'host',
      subjectNormalizer: 'lower',
      objectFieldsText: '',
      objectJoin: '',
      objectNormalizer: 'lower',
      metricField: 'traffic.bytes_out',
      minActiveDays: '3',
      surpriseFloorBits: '6',
      burstMultiplier: '4',
      burstFloor: '10485760',
      fleetCommonDamping: true,
    },
  },
];

let whereRowCounter = 0;
function nextWhereRowId(): string {
  whereRowCounter += 1;
  return `where_${whereRowCounter}`;
}

function splitCsv(raw: string): string[] {
  return raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
}

function deriveSlug(name: string): string {
  const snake = toSnakeCase(name).replace(/[^a-z0-9_]/g, '');
  if (!snake) return '';
  const prefixed = /^[a-z]/.test(snake) ? snake : `b_${snake}`;
  return prefixed.slice(0, 64);
}

function deriveCloneSlug(sourceSlug: string): string {
  const base = sourceSlug
    .replace(/^custom\./i, '')
    .replace(/[^a-z0-9_]/gi, '_')
    .replace(/__+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  const safeBase = /^[a-z]/.test(base) ? base : `custom_${base || 'baseline'}`;
  const trimmed = safeBase.slice(0, 56).replace(/_+$/, '');
  return `${trimmed}_custom`;
}

function defaultFormState(): FormState {
  return {
    name: '',
    slug: '',
    description: '',
    family: 'custom',
    mode: 'categorical',
    privileged: false,
    enabled: true,
    shadow: false,
    classUidsText: '',
    sourceTypesText: '',
    whereClauses: [],
    subjectFieldsText: '',
    subjectKind: 'user',
    subjectNormalizer: 'lower',
    objectFieldsText: '',
    objectJoin: '',
    objectNormalizer: 'lower',
    metricField: '',
    minActiveDays: '3',
    surpriseFloorBits: '6',
    fanoutThreshold: '10',
    burstMultiplier: '4',
    burstFloor: '10',
    fleetCommonDamping: true,
    maxEdgesPerTenant: '',
  };
}

function stateFromDefinition(
  item: BaselineDefinitionItem,
  opts: { clone: boolean },
): FormState {
  const base = defaultFormState();
  const spec = item.spec;
  const whereClauses: WhereClauseRow[] = (spec?.match?.where ?? []).map((clause) => ({
    id: nextWhereRowId(),
    field: clause.field,
    op: clause.op,
    valueText:
      clause.op === 'in' || clause.op === 'not_in'
        ? (clause.values ?? []).join(', ')
        : (clause.value ?? ''),
    caseSensitive: Boolean(clause.case_sensitive),
  }));

  return {
    ...base,
    name: opts.clone ? `${item.name} (custom)` : item.name,
    slug: opts.clone ? deriveCloneSlug(item.slug) : item.slug,
    description: item.description ?? '',
    family: item.family || 'custom',
    mode: item.mode,
    privileged: item.privileged,
    enabled: opts.clone ? true : item.enabled,
    shadow: item.shadow,
    classUidsText: (spec?.match?.class_uids ?? []).join(', '),
    sourceTypesText: (spec?.match?.source_types ?? []).join(', '),
    whereClauses,
    subjectFieldsText: (spec?.subject?.fields ?? []).join(', '),
    subjectKind: spec?.subject?.kind ?? '',
    subjectNormalizer: spec?.subject?.normalizer ?? 'lower',
    objectFieldsText: (spec?.object?.fields ?? []).join(', '),
    objectJoin: spec?.object?.join ?? '',
    objectNormalizer: spec?.object?.normalizer ?? 'lower',
    metricField: spec?.metric?.field ?? '',
    minActiveDays:
      spec?.thresholds?.min_active_days != null
        ? String(spec.thresholds.min_active_days)
        : '3',
    surpriseFloorBits:
      spec?.thresholds?.surprise_floor_bits != null
        ? String(spec.thresholds.surprise_floor_bits)
        : '6',
    fanoutThreshold:
      spec?.thresholds?.fanout_threshold != null
        ? String(spec.thresholds.fanout_threshold)
        : '10',
    burstMultiplier:
      spec?.thresholds?.burst_multiplier != null
        ? String(spec.thresholds.burst_multiplier)
        : '4',
    burstFloor:
      spec?.thresholds?.burst_floor != null
        ? String(spec.thresholds.burst_floor)
        : item.mode === 'volume'
          ? '1048576'
          : '10',
    fleetCommonDamping: spec?.thresholds?.fleet_common_damping ?? true,
    maxEdgesPerTenant:
      spec?.limits?.max_edges_per_tenant != null
        ? String(spec.limits.max_edges_per_tenant)
        : '',
  };
}

function serializeSnapshot(state: FormState): string {
  return JSON.stringify({
    ...state,
    whereClauses: state.whereClauses.map(({ field, op, valueText, caseSensitive }) => ({
      field,
      op,
      valueText,
      caseSensitive,
    })),
  });
}

function parseClassUids(raw: string): { uids: number[]; invalidTokens: string[]; forbidden: number[] } {
  const tokens = raw
    .split(/[,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const uids: number[] = [];
  const seen = new Set<number>();
  const invalidTokens: string[] = [];
  const forbidden: number[] = [];

  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      invalidTokens.push(token);
      continue;
    }
    const n = Number.parseInt(token, 10);
    if (!Number.isSafeInteger(n) || n <= 0) {
      invalidTokens.push(token);
      continue;
    }
    if (FORBIDDEN_CLASS_UIDS.has(n)) {
      if (!forbidden.includes(n)) forbidden.push(n);
      continue;
    }
    if (!seen.has(n)) {
      seen.add(n);
      uids.push(n);
    }
  }
  return { uids, invalidTokens, forbidden };
}

function parseOptionalNumber(
  raw: string,
  opts: { integer?: boolean; min?: number; max?: number },
): number | null | 'invalid' {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (opts.integer) {
    if (!/^-?\d+$/.test(trimmed)) return 'invalid';
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(parsed)) return 'invalid';
    if (opts.min != null && parsed < opts.min) return 'invalid';
    if (opts.max != null && parsed > opts.max) return 'invalid';
    return parsed;
  }
  if (!/^-?\d+(\.\d+)?$/.test(trimmed)) return 'invalid';
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) return 'invalid';
  if (opts.min != null && parsed < opts.min) return 'invalid';
  if (opts.max != null && parsed > opts.max) return 'invalid';
  return parsed;
}

interface ValidationErrors {
  name?: string;
  slug?: string;
  classUids?: string;
  where?: string;
  subjectFields?: string;
  objectFields?: string;
  metricField?: string;
  thresholds?: string;
}

function validateAndBuildSpec(
  state: FormState,
  isEdit: boolean,
): { errors: ValidationErrors; spec?: BaselineDefinitionSpec } {
  const errors: ValidationErrors = {};

  if (!state.name.trim()) {
    errors.name = 'Name is required.';
  }

  const cleanSlug = state.slug.trim();
  if (!isEdit) {
    if (!cleanSlug) {
      errors.slug = 'Slug is required.';
    } else if (!SLUG_REGEX.test(cleanSlug)) {
      errors.slug = 'Use lowercase snake_case starting with a letter (2-64 chars: a-z, 0-9, _).';
    }
  }

  const { uids, invalidTokens, forbidden } = parseClassUids(state.classUidsText);
  if (forbidden.length > 0) {
    errors.classUids = `Class UID${forbidden.length > 1 ? 's' : ''} ${forbidden.join(', ')} forbidden to prevent recursive finding feedback loops.`;
  } else if (invalidTokens.length > 0) {
    errors.classUids = `Invalid class UID: ${invalidTokens.join(', ')}. Use positive OCSF integers (e.g. 1007, 4003).`;
  } else if (uids.length === 0) {
    errors.classUids = 'Select or enter at least one OCSF class UID.';
  }

  const builtWhere: BaselineWhereClause[] = [];
  for (let i = 0; i < state.whereClauses.length; i++) {
    const row = state.whereClauses[i];
    const field = row.field.trim();
    if (!field) {
      errors.where = `Where clause #${i + 1} requires an OCSF field path.`;
      break;
    }
    if (row.op === 'exists' || row.op === 'not_exists') {
      builtWhere.push({ field, op: row.op });
    } else if (row.op === 'in' || row.op === 'not_in') {
      const values = splitCsv(row.valueText);
      if (values.length === 0) {
        errors.where = `Where clause #${i + 1} (${row.op}) requires at least one comma-separated value.`;
        break;
      }
      builtWhere.push({
        field,
        op: row.op,
        values,
        ...(row.caseSensitive ? { case_sensitive: true } : {}),
      });
    } else {
      const value = row.valueText.trim();
      if (!value) {
        errors.where = `Where clause #${i + 1} (${row.op}) requires a value.`;
        break;
      }
      builtWhere.push({
        field,
        op: row.op,
        value,
        ...(row.caseSensitive ? { case_sensitive: true } : {}),
      });
    }
  }

  const subjectFields = splitCsv(state.subjectFieldsText);
  if (subjectFields.length === 0) {
    errors.subjectFields = 'Enter at least one OCSF subject field path (e.g. actor.user.name).';
  }

  const objectFields = splitCsv(state.objectFieldsText);
  const metricField = state.metricField.trim();
  if (state.mode === 'categorical' || state.mode === 'cardinality') {
    if (objectFields.length === 0) {
      errors.objectFields = 'Enter at least one OCSF object field path for X → Y baselines.';
    }
  } else if (state.mode === 'volume') {
    if (!metricField) {
      errors.metricField = 'Enter a numeric OCSF metric field (e.g. traffic.bytes_out).';
    }
  }

  const minActiveDays = parseOptionalNumber(state.minActiveDays, { integer: true, min: 1, max: 90 });
  const surpriseFloorBits = parseOptionalNumber(state.surpriseFloorBits, { min: 1, max: 30 });
  const fanoutThreshold =
    state.mode === 'cardinality'
      ? parseOptionalNumber(state.fanoutThreshold, { integer: true, min: 2, max: 512 })
      : null;
  const burstMultiplier =
    state.mode === 'rate_burst' || state.mode === 'volume'
      ? parseOptionalNumber(state.burstMultiplier, { min: 1.5, max: 100 })
      : null;
  const burstFloor =
    state.mode === 'rate_burst' || state.mode === 'volume'
      ? parseOptionalNumber(state.burstFloor, { min: 1, max: 1_000_000_000_000 })
      : null;
  const maxEdges = parseOptionalNumber(state.maxEdgesPerTenant, {
    integer: true,
    min: 100,
    max: 250_000,
  });

  if (
    minActiveDays === 'invalid' ||
    surpriseFloorBits === 'invalid' ||
    fanoutThreshold === 'invalid' ||
    burstMultiplier === 'invalid' ||
    burstFloor === 'invalid' ||
    maxEdges === 'invalid'
  ) {
    errors.thresholds =
      'Check threshold/limit bounds: min_active_days 1-90, surprise_floor_bits 1-30, fanout_threshold 2-512, burst_multiplier 1.5-100, burst_floor 1-1e12, max_edges_per_tenant 100-250000.';
  }

  if (Object.keys(errors).length > 0) {
    return { errors };
  }

  const sourceTypes = splitCsv(state.sourceTypesText);
  const spec: BaselineDefinitionSpec = {
    match: {
      class_uids: uids,
      ...(sourceTypes.length > 0 ? { source_types: sourceTypes } : {}),
      ...(builtWhere.length > 0 ? { where: builtWhere } : {}),
    },
    subject: {
      fields: subjectFields,
      ...(state.subjectKind.trim() ? { kind: state.subjectKind.trim() } : {}),
      normalizer: state.subjectNormalizer,
    },
    object:
      state.mode === 'volume'
        ? null
        : objectFields.length > 0
          ? {
              fields: objectFields,
              ...(state.objectJoin.length > 0 ? { join: state.objectJoin } : { join: null }),
              normalizer: state.objectNormalizer,
            }
          : null,
    metric: state.mode === 'volume' ? { field: metricField } : null,
    thresholds: {
      ...(typeof minActiveDays === 'number' ? { min_active_days: minActiveDays } : {}),
      ...(typeof surpriseFloorBits === 'number' ? { surprise_floor_bits: surpriseFloorBits } : {}),
      ...(typeof fanoutThreshold === 'number' ? { fanout_threshold: fanoutThreshold } : {}),
      ...(typeof burstMultiplier === 'number' ? { burst_multiplier: burstMultiplier } : {}),
      ...(typeof burstFloor === 'number' ? { burst_floor: burstFloor } : {}),
      fleet_common_damping: state.fleetCommonDamping,
    },
    ...(typeof maxEdges === 'number'
      ? { limits: { max_edges_per_tenant: maxEdges } }
      : {}),
  };

  return { errors: {}, spec };
}

function SectionHeading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-2 flex items-center justify-between">
      <h3 className="text-[12px] font-medium text-foreground">{children}</h3>
      {aside && <div className="text-[11px] text-muted-foreground">{aside}</div>}
    </div>
  );
}

function FieldLabel({
  htmlFor,
  children,
  hint,
}: {
  htmlFor?: string;
  children: ReactNode;
  hint?: ReactNode;
}) {
  return (
    <div className="mb-1 flex items-center justify-between text-[11.5px] font-medium text-muted-foreground">
      <label htmlFor={htmlFor}>{children}</label>
      {hint != null && <span className="text-[10.5px] font-normal text-muted-foreground/75">{hint}</span>}
    </div>
  );
}

const INPUT_CLS =
  'h-8 w-full rounded-md border border-border bg-input px-2.5 text-[12px] text-foreground placeholder:text-muted-foreground/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60';

const MONO_INPUT_CLS =
  'h-8 w-full rounded-md border border-border bg-input px-2.5 font-mono text-[11.5px] text-foreground placeholder:font-sans placeholder:text-muted-foreground/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60';

function buildPlainPreview(form: FormState): string {
  const { uids } = parseClassUids(form.classUidsText);
  const classNames = uids.map((uid) => {
    const known = CURATED_OCSF_CLASSES.find((c) => c.uid === uid);
    return known ? known.label.replace(/^\d+\s+/, '') : `class ${uid}`;
  });
  const subject = splitCsv(form.subjectFieldsText)[0];
  const object = splitCsv(form.objectFieldsText)[0];
  const metric = form.metricField.trim();
  const days = form.minActiveDays.trim() || '3';

  if (classNames.length === 0 || !subject) {
    return 'Pick a preset above, or choose an event type and subject field below.';
  }
  const eventScope = classNames.join(' / ');
  if (form.mode === 'volume') {
    return `Watches ${metric || 'a numeric metric'} per ${subject} in ${eventScope} events and flags spikes after ${days}d warmup.`;
  }
  if (form.mode === 'rate_burst') {
    return `Watches event rate per ${subject} in ${eventScope} events and flags sudden bursts after ${days}d warmup.`;
  }
  if (form.mode === 'cardinality') {
    return `Counts distinct ${object || 'objects'} per ${subject} in ${eventScope} events and flags fan-out spikes after ${days}d warmup.`;
  }
  return `Learns habitual ${object || 'behavior'} for each ${subject} in ${eventScope} events and flags unseen pairs after ${days}d warmup.`;
}

export function BaselineDefinitionFormSheet({
  open,
  onOpenChange,
  editing = null,
  cloneFrom = null,
  onSaved,
}: BaselineDefinitionFormSheetProps) {
  const isEdit = editing !== null;
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [form, setForm] = useState<FormState>(() => defaultFormState());
  const [initialSnapshot, setInitialSnapshot] = useState<string>(() =>
    serializeSnapshot(defaultFormState()),
  );
  const [slugManuallyEdited, setSlugManuallyEdited] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [thresholdsOpen, setThresholdsOpen] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<ValidationErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const next = editing
      ? stateFromDefinition(editing, { clone: false })
      : cloneFrom
        ? stateFromDefinition(cloneFrom, { clone: true })
        : defaultFormState();
    setForm(next);
    setInitialSnapshot(serializeSnapshot(next));
    setSlugManuallyEdited(Boolean(editing || cloneFrom));
    setAdvancedOpen(false);
    setThresholdsOpen(false);
    setFieldErrors({});
    setSubmitError(null);
  }, [open, editing, cloneFrom]);

  const isDirty = useMemo(
    () => serializeSnapshot(form) !== initialSnapshot,
    [form, initialSnapshot],
  );

  const selectedClassUids = useMemo(() => {
    return new Set(parseClassUids(form.classUidsText).uids);
  }, [form.classUidsText]);

  type SavePayload =
    | { kind: 'update'; slug: string; body: UpdateBaselineDefinitionRequest }
    | { kind: 'create'; body: CreateBaselineDefinitionRequest };

  const saveMutation = useMutation({
    mutationFn: async (payload: SavePayload) => {
      if (payload.kind === 'update') {
        return api.baselines.updateDefinition(payload.slug, payload.body);
      }
      return api.baselines.createDefinition(payload.body);
    },
    onSuccess: (saved, payload) => {
      const wasEdit = payload.kind === 'update';
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
      toast({
        title: wasEdit ? `Updated ${saved.slug}` : `Created ${saved.slug}`,
        description: wasEdit
          ? 'Custom baseline definition updated and pushed to nano/spool.'
          : 'Custom baseline definition registered on nano/spool.',
      });
      onSaved?.(saved);
      onOpenChange(false);
    },
    onError: (err) => {
      const message = err instanceof Error ? err.message : String(err);
      setSubmitError(message || 'Failed to save baseline definition.');
    },
  });

  const updateField = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
    setSubmitError(null);
  };

  const handleNameChange = (value: string) => {
    setForm((prev) => ({
      ...prev,
      name: value,
      slug: !isEdit && !slugManuallyEdited ? deriveSlug(value) : prev.slug,
    }));
    setFieldErrors((prev) => ({ ...prev, name: undefined, slug: undefined }));
    setSubmitError(null);
  };

  const handleToggleClassUid = (uid: number) => {
    const rawTokens = form.classUidsText
      .split(/[,\s]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    const matchesUid = (t: string) => /^\d+$/.test(t) && Number.parseInt(t, 10) === uid;
    const exists = rawTokens.some(matchesUid);
    const nextTokens = exists ? rawTokens.filter((t) => !matchesUid(t)) : [...rawTokens, String(uid)];
    updateField('classUidsText', nextTokens.join(', '));
    setFieldErrors((prev) => ({ ...prev, classUids: undefined }));
  };

  const applyPreset = (preset: StarterPreset) => {
    setForm((prev) => ({
      ...prev,
      ...preset.state,
      whereClauses: (preset.state.whereClauses ?? []).map((row) => ({
        ...row,
        id: nextWhereRowId(),
      })),
    }));
    setSlugManuallyEdited(false);
    setFieldErrors({});
    setSubmitError(null);
  };

  const addWhereClause = () => {
    setForm((prev) => ({
      ...prev,
      whereClauses: [
        ...prev.whereClauses,
        { id: nextWhereRowId(), field: '', op: 'eq', valueText: '', caseSensitive: false },
      ],
    }));
    setFieldErrors((prev) => ({ ...prev, where: undefined }));
  };

  const updateWhereClause = (id: string, patch: Partial<WhereClauseRow>) => {
    setForm((prev) => ({
      ...prev,
      whereClauses: prev.whereClauses.map((row) => (row.id === id ? { ...row, ...patch } : row)),
    }));
    setFieldErrors((prev) => ({ ...prev, where: undefined }));
  };

  const removeWhereClause = (id: string) => {
    setForm((prev) => ({
      ...prev,
      whereClauses: prev.whereClauses.filter((row) => row.id !== id),
    }));
    setFieldErrors((prev) => ({ ...prev, where: undefined }));
  };

  const handleSubmit = () => {
    setSubmitError(null);
    const { errors, spec } = validateAndBuildSpec(form, isEdit);
    if (Object.keys(errors).length > 0 || !spec) {
      setFieldErrors(errors);
      if (errors.slug || errors.where) setAdvancedOpen(true);
      if (errors.thresholds) {
        setAdvancedOpen(true);
        setThresholdsOpen(true);
      }
      return;
    }
    setFieldErrors({});
    if (isEdit && editing) {
      saveMutation.mutate({
        kind: 'update',
        slug: editing.slug,
        body: {
          name: form.name.trim(),
          description: form.description.trim(),
          family: form.family,
          mode: form.mode,
          privileged: form.privileged,
          enabled: form.enabled,
          shadow: form.shadow,
          spec,
        },
      });
    } else {
      saveMutation.mutate({
        kind: 'create',
        body: {
          slug: form.slug.trim(),
          name: form.name.trim(),
          description: form.description.trim() || undefined,
          family: form.family,
          mode: form.mode,
          privileged: form.privileged,
          enabled: form.enabled,
          shadow: form.shadow,
          spec,
        },
      });
    }
  };

  const thresholdsSummary = [
    `${form.minActiveDays || '3'}d warmup`,
    `${form.surpriseFloorBits || '6'} bits floor`,
    form.maxEdgesPerTenant ? `${form.maxEdgesPerTenant} max edges` : null,
  ]
    .filter(Boolean)
    .join(', ');

  const advancedSummary = [
    form.slug ? `custom.${form.slug}` : null,
    form.whereClauses.length > 0
      ? `${form.whereClauses.length} filter${form.whereClauses.length === 1 ? '' : 's'}`
      : null,
    form.sourceTypesText.trim() ? 'source-scoped' : null,
    thresholdsSummary,
  ]
    .filter(Boolean)
    .join(' · ');

  const plainPreview = useMemo(() => buildPlainPreview(form), [form]);

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      icon={<SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />}
      title={
        isEdit
          ? `Edit ${editing?.name}`
          : cloneFrom
            ? `Clone ${cloneFrom.name}`
            : 'New baseline'
      }
      meta={
        isEdit && editing ? (
          <span>custom.{editing.slug}</span>
        ) : form.slug ? (
          <span>custom.{form.slug}</span>
        ) : undefined
      }
      guardDirty={isDirty && !saveMutation.isPending}
      onSubmit={handleSubmit}
      pending={saveMutation.isPending}
      submitLabel={isEdit ? 'Save changes' : 'Create baseline'}
      data-testid="baseline-definition-form-sheet"
    >
      <div className="space-y-5">
        {submitError && (
          <div
            role="alert"
            data-testid="definition-form-error"
            className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-[11.5px] text-destructive"
          >
            {submitError}
          </div>
        )}

        {/* Quick starter presets (create mode only) */}
        {!isEdit && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[11.5px] text-muted-foreground">Presets</span>
            {STARTER_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                data-testid={`definition-preset-${preset.id}`}
                onClick={() => applyPreset(preset)}
                className="h-7 rounded-md border border-border bg-card px-2.5 text-[11.5px] text-foreground transition-colors hover:border-primary/50 hover:bg-primary/10 hover:text-primary"
              >
                {preset.label}
              </button>
            ))}
          </div>
        )}

        {/* Live plain-English summary */}
        <p
          data-testid="definition-plain-preview"
          className="rounded-md bg-foreground/[0.03] px-3 py-2 text-[12px] leading-relaxed text-muted-foreground"
        >
          {plainPreview}
        </p>

        {/* Core fields */}
        <div className="space-y-4">
          <div>
            <FieldLabel htmlFor="def-name">Name</FieldLabel>
            <input
              id="def-name"
              type="text"
              value={form.name}
              onChange={(e) => handleNameChange(e.target.value)}
              placeholder="Process to external domain"
              aria-invalid={Boolean(fieldErrors.name)}
              aria-describedby={fieldErrors.name ? 'def-name-error' : undefined}
              className={cn(INPUT_CLS, fieldErrors.name && 'border-destructive')}
            />
            {fieldErrors.name && (
              <p id="def-name-error" className="mt-1 text-[11px] text-destructive">
                {fieldErrors.name}
              </p>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <FieldLabel htmlFor="def-mode">Mode</FieldLabel>
              <Select
                value={form.mode}
                onValueChange={(v) => {
                  const nextMode = v as BaselineDefinitionMode;
                  updateField('mode', nextMode);
                  setFieldErrors((prev) => ({
                    ...prev,
                    objectFields: undefined,
                    metricField: undefined,
                  }));
                }}
              >
                <SelectTrigger id="def-mode" className="h-8 px-2.5 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {MODE_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div>
              <FieldLabel htmlFor="def-family">Family</FieldLabel>
              <Select
                value={form.family}
                onValueChange={(v) => updateField('family', v)}
              >
                <SelectTrigger id="def-family" className="h-8 px-2.5 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {FORM_FAMILY_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* Events to watch */}
          <div>
            <FieldLabel htmlFor="def-class-uids" hint="click presets or enter UIDs">
              <Term id="ocsf">OCSF</Term> Class UIDs
            </FieldLabel>
            <div className="mb-2 flex flex-wrap gap-1.5">
              {CURATED_OCSF_CLASSES.map((cls) => {
                const active = selectedClassUids.has(cls.uid);
                return (
                  <button
                    key={cls.uid}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleToggleClassUid(cls.uid)}
                    className={cn(
                      'h-7 rounded-md border px-2 text-[11.5px] transition-colors',
                      active
                        ? 'border-primary/50 bg-primary/15 text-primary'
                        : 'border-border bg-card text-muted-foreground hover:text-foreground',
                    )}
                  >
                    {cls.label.replace(/^\d+\s+/, '')}
                  </button>
                );
              })}
            </div>
            <input
              id="def-class-uids"
              type="text"
              value={form.classUidsText}
              onChange={(e) => {
                updateField('classUidsText', e.target.value);
                setFieldErrors((prev) => ({ ...prev, classUids: undefined }));
              }}
              placeholder="1007, 4003"
              aria-invalid={Boolean(fieldErrors.classUids)}
              aria-describedby={fieldErrors.classUids ? 'def-class-uids-error' : undefined}
              className={cn(MONO_INPUT_CLS, fieldErrors.classUids && 'border-destructive')}
            />
            {fieldErrors.classUids && (
              <p id="def-class-uids-error" className="mt-1 text-[11px] text-destructive">
                {fieldErrors.classUids}
              </p>
            )}
          </div>

          {/* Subject -> Object or Metric */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <FieldLabel htmlFor="def-subject-fields">Subject fields</FieldLabel>
              <input
                id="def-subject-fields"
                type="text"
                value={form.subjectFieldsText}
                onChange={(e) => {
                  updateField('subjectFieldsText', e.target.value);
                  setFieldErrors((prev) => ({ ...prev, subjectFields: undefined }));
                }}
                placeholder="actor.user.name, device.hostname"
                aria-invalid={Boolean(fieldErrors.subjectFields)}
                aria-describedby={fieldErrors.subjectFields ? 'def-subject-error' : undefined}
                className={cn(MONO_INPUT_CLS, fieldErrors.subjectFields && 'border-destructive')}
              />
              {fieldErrors.subjectFields && (
                <p id="def-subject-error" className="mt-1 text-[11px] text-destructive">
                  {fieldErrors.subjectFields}
                </p>
              )}
            </div>

            {form.mode !== 'volume' ? (
              <div>
                <FieldLabel
                  htmlFor="def-object-fields"
                  hint={form.mode === 'rate_burst' ? 'optional' : undefined}
                >
                  Object fields
                </FieldLabel>
                <input
                  id="def-object-fields"
                  type="text"
                  value={form.objectFieldsText}
                  onChange={(e) => {
                    updateField('objectFieldsText', e.target.value);
                    setFieldErrors((prev) => ({ ...prev, objectFields: undefined }));
                  }}
                  placeholder="query.hostname"
                  aria-invalid={Boolean(fieldErrors.objectFields)}
                  aria-describedby={fieldErrors.objectFields ? 'def-object-error' : undefined}
                  className={cn(MONO_INPUT_CLS, fieldErrors.objectFields && 'border-destructive')}
                />
                {fieldErrors.objectFields && (
                  <p id="def-object-error" className="mt-1 text-[11px] text-destructive">
                    {fieldErrors.objectFields}
                  </p>
                )}
              </div>
            ) : (
              <div>
                <FieldLabel htmlFor="def-metric-field">Metric field</FieldLabel>
                <input
                  id="def-metric-field"
                  type="text"
                  value={form.metricField}
                  onChange={(e) => {
                    updateField('metricField', e.target.value);
                    setFieldErrors((prev) => ({ ...prev, metricField: undefined }));
                  }}
                  placeholder="traffic.bytes_out"
                  aria-invalid={Boolean(fieldErrors.metricField)}
                  aria-describedby={fieldErrors.metricField ? 'def-metric-error' : undefined}
                  className={cn(MONO_INPUT_CLS, fieldErrors.metricField && 'border-destructive')}
                />
                {fieldErrors.metricField && (
                  <p id="def-metric-error" className="mt-1 text-[11px] text-destructive">
                    {fieldErrors.metricField}
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Simple inline toggles */}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1">
            <label htmlFor="def-enabled" className="flex cursor-pointer items-center gap-2 text-[12px] text-foreground">
              <Checkbox
                id="def-enabled"
                checked={form.enabled}
                onCheckedChange={(checked) => updateField('enabled', checked === true)}
              />
              Enabled
            </label>

            <label htmlFor="def-shadow" className="flex cursor-pointer items-center gap-2 text-[12px] text-foreground">
              <Checkbox
                id="def-shadow"
                checked={form.shadow}
                onCheckedChange={(checked) => updateField('shadow', checked === true)}
              />
              Shadow soak
            </label>

            <label htmlFor="def-privileged" className="flex cursor-pointer items-center gap-2 text-[12px] text-foreground">
              <Checkbox
                id="def-privileged"
                checked={form.privileged}
                onCheckedChange={(checked) => updateField('privileged', checked === true)}
              />
              Privileged
            </label>
          </div>
        </div>

        {/* Advanced disclosure (slug, description, filters, normalizers, thresholds) */}
        <section className="border-t border-border/70 pt-3">
          <button
            type="button"
            data-testid="definition-advanced-toggle"
            onClick={() => setAdvancedOpen((v) => !v)}
            aria-expanded={advancedOpen}
            className="flex w-full items-center justify-between py-1 text-left transition-colors hover:text-foreground"
          >
            <span className="flex items-center gap-1.5 text-[12px] font-medium text-foreground">
              {advancedOpen ? (
                <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
              )}
              Advanced options
            </span>
            <span className="truncate pl-3 font-mono text-[10.5px] text-muted-foreground">
              {advancedSummary}
            </span>
          </button>

          {advancedOpen && (
            <div className="mt-4 space-y-5">
              {/* Slug & Description */}
              <div className="space-y-3">
                <div>
                  <FieldLabel htmlFor="def-slug" hint={isEdit ? 'immutable' : 'snake_case'}>
                    Slug
                  </FieldLabel>
                  <input
                    id="def-slug"
                    type="text"
                    value={form.slug}
                    disabled={isEdit}
                    onChange={(e) => {
                      setSlugManuallyEdited(true);
                      updateField('slug', e.target.value);
                      setFieldErrors((prev) => ({ ...prev, slug: undefined }));
                    }}
                    placeholder="snowflake_schema_fanout"
                    aria-invalid={Boolean(fieldErrors.slug)}
                    aria-describedby={fieldErrors.slug ? 'def-slug-error' : undefined}
                    className={cn(MONO_INPUT_CLS, fieldErrors.slug && 'border-destructive')}
                  />
                  {fieldErrors.slug && (
                    <p id="def-slug-error" className="mt-1 text-[11px] text-destructive">
                      {fieldErrors.slug}
                    </p>
                  )}
                </div>

                <div>
                  <FieldLabel htmlFor="def-description" hint="optional">
                    Description
                  </FieldLabel>
                  <textarea
                    id="def-description"
                    rows={2}
                    value={form.description}
                    onChange={(e) => updateField('description', e.target.value)}
                    placeholder="What behavior this baseline learns and when deviations matter."
                    className="w-full resize-none rounded-md border border-border bg-input px-2.5 py-1.5 text-[12px] text-foreground placeholder:text-muted-foreground/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  />
                </div>
              </div>

              {/* Filters */}
              <div className="space-y-3">
                <SectionHeading>Filters</SectionHeading>
                <div>
                  <FieldLabel htmlFor="def-source-types" hint="optional, comma-separated">
                    Source types
                  </FieldLabel>
                  <input
                    id="def-source-types"
                    type="text"
                    value={form.sourceTypesText}
                    onChange={(e) => updateField('sourceTypesText', e.target.value)}
                    placeholder="aws_cloudtrail, okta, sysmon"
                    className={MONO_INPUT_CLS}
                  />
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-[11.5px] font-medium text-muted-foreground">
                      Where clauses
                    </span>
                    <button
                      type="button"
                      onClick={addWhereClause}
                      data-testid="add-where-clause-btn"
                      className="inline-flex h-6 items-center gap-1 rounded-md border border-border bg-card px-2 text-[11px] text-foreground transition-colors hover:bg-accent"
                    >
                      <Plus className="h-3 w-3" strokeWidth={1.5} />
                      Add clause
                    </button>
                  </div>

                  {form.whereClauses.length > 0 && (
                    <div className="space-y-1.5">
                      {form.whereClauses.map((clause, idx) => {
                        const needsValue = clause.op !== 'exists' && clause.op !== 'not_exists';
                        const isListOp = clause.op === 'in' || clause.op === 'not_in';
                        return (
                          <div
                            key={clause.id}
                            data-testid="where-clause-row"
                            className="flex flex-wrap items-center gap-1.5"
                          >
                            <input
                              type="text"
                              aria-label={`Where clause ${idx + 1} field`}
                              value={clause.field}
                              onChange={(e) => updateWhereClause(clause.id, { field: e.target.value })}
                              placeholder="status_id"
                              className="h-7 min-w-[120px] flex-1 rounded-md border border-border bg-input px-2 font-mono text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                            />
                            <Select
                              value={clause.op}
                              onValueChange={(v) =>
                                updateWhereClause(clause.id, { op: v as BaselineWhereOp })
                              }
                            >
                              <SelectTrigger
                                aria-label={`Where clause ${idx + 1} operator`}
                                className="h-7 w-auto min-w-[110px] gap-1 px-2 py-1 font-mono text-[11px]"
                              >
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {WHERE_OP_OPTIONS.map((opt) => (
                                  <SelectItem
                                    key={opt.value}
                                    value={opt.value}
                                    className="font-mono text-[11px]"
                                  >
                                    {opt.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            {needsValue && (
                              <>
                                <input
                                  type="text"
                                  aria-label={`Where clause ${idx + 1} value`}
                                  value={clause.valueText}
                                  onChange={(e) =>
                                    updateWhereClause(clause.id, { valueText: e.target.value })
                                  }
                                  placeholder={isListOp ? 'val1, val2' : 'value'}
                                  className="h-7 min-w-[120px] flex-1 rounded-md border border-border bg-input px-2 font-mono text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                                />
                                <label
                                  htmlFor={`where-case-${clause.id}`}
                                  title="Case-sensitive match"
                                  className="inline-flex cursor-pointer items-center gap-1 px-1 font-mono text-[10px] text-muted-foreground"
                                >
                                  <Checkbox
                                    id={`where-case-${clause.id}`}
                                    checked={clause.caseSensitive}
                                    onCheckedChange={(checked) =>
                                      updateWhereClause(clause.id, { caseSensitive: checked === true })
                                    }
                                    className="size-3.5"
                                  />
                                  Aa
                                </label>
                              </>
                            )}
                            <button
                              type="button"
                              onClick={() => removeWhereClause(clause.id)}
                              aria-label={`Remove where clause ${idx + 1}`}
                              className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-destructive"
                            >
                              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  )}
                  {fieldErrors.where && (
                    <p className="mt-1 text-[11px] text-destructive">{fieldErrors.where}</p>
                  )}
                </div>
              </div>

              {/* Field normalization */}
              <div className="space-y-3">
                <SectionHeading>Field normalization</SectionHeading>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <FieldLabel htmlFor="def-subject-kind" hint="optional">
                      Subject kind
                    </FieldLabel>
                    <input
                      id="def-subject-kind"
                      list="baseline-subject-kinds"
                      type="text"
                      value={form.subjectKind}
                      onChange={(e) => updateField('subjectKind', e.target.value)}
                      placeholder="user"
                      className={MONO_INPUT_CLS}
                    />
                    <datalist id="baseline-subject-kinds">
                      {SUBJECT_KIND_SUGGESTIONS.map((kind) => (
                        <option key={kind} value={kind} />
                      ))}
                    </datalist>
                  </div>

                  <div>
                    <FieldLabel htmlFor="def-subject-normalizer">Subject normalizer</FieldLabel>
                    <Select
                      value={form.subjectNormalizer}
                      onValueChange={(v) =>
                        updateField('subjectNormalizer', v as BaselineNormalizer)
                      }
                    >
                      <SelectTrigger
                        id="def-subject-normalizer"
                        className="h-8 px-2.5 font-mono text-[11.5px]"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {NORMALIZER_OPTIONS.map((opt) => (
                          <SelectItem
                            key={opt.value}
                            value={opt.value}
                            className="font-mono text-[11.5px]"
                          >
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  {form.mode !== 'volume' && (
                    <>
                      <div>
                        <FieldLabel htmlFor="def-object-join" hint="optional">
                          Join separator
                        </FieldLabel>
                        <input
                          id="def-object-join"
                          type="text"
                          value={form.objectJoin}
                          onChange={(e) => updateField('objectJoin', e.target.value)}
                          placeholder=":"
                          className={MONO_INPUT_CLS}
                        />
                      </div>

                      <div>
                        <FieldLabel htmlFor="def-object-normalizer">Object normalizer</FieldLabel>
                        <Select
                          value={form.objectNormalizer}
                          onValueChange={(v) =>
                            updateField('objectNormalizer', v as BaselineNormalizer)
                          }
                        >
                          <SelectTrigger
                            id="def-object-normalizer"
                            className="h-8 px-2.5 font-mono text-[11.5px]"
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {NORMALIZER_OPTIONS.map((opt) => (
                              <SelectItem
                                key={opt.value}
                                value={opt.value}
                                className="font-mono text-[11.5px]"
                              >
                                {opt.label}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </>
                  )}
                </div>
              </div>

              {/* Thresholds & Safety Limits */}
              <div className="space-y-3 border-t border-border/60 pt-3">
                <button
                  type="button"
                  onClick={() => setThresholdsOpen((v) => !v)}
                  aria-expanded={thresholdsOpen}
                  className="flex w-full items-center justify-between text-left"
                >
                  <span className="flex items-center gap-1.5 text-[12px] font-medium text-foreground">
                    {thresholdsOpen ? (
                      <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                    )}
                    Thresholds &amp; Safety Limits
                  </span>
                  <span className="font-mono text-[10.5px] text-muted-foreground">
                    {thresholdsSummary}
                  </span>
                </button>

                {thresholdsOpen && (
                  <div className="space-y-3 pt-1">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <FieldLabel htmlFor="def-min-days" hint="1-90 days">
                          min_active_days
                        </FieldLabel>
                        <input
                          id="def-min-days"
                          type="number"
                          min={1}
                          max={90}
                          value={form.minActiveDays}
                          onChange={(e) => updateField('minActiveDays', e.target.value)}
                          className={MONO_INPUT_CLS}
                        />
                      </div>

                      <div>
                        <FieldLabel htmlFor="def-surprise-floor" hint="1-30 bits">
                          surprise_floor_bits
                        </FieldLabel>
                        <input
                          id="def-surprise-floor"
                          type="number"
                          step="0.5"
                          min={1}
                          max={30}
                          value={form.surpriseFloorBits}
                          onChange={(e) => updateField('surpriseFloorBits', e.target.value)}
                          className={MONO_INPUT_CLS}
                        />
                      </div>

                      {form.mode === 'cardinality' && (
                        <div>
                          <FieldLabel htmlFor="def-fanout-threshold" hint="2-512 distinct">
                            fanout_threshold
                          </FieldLabel>
                          <input
                            id="def-fanout-threshold"
                            type="number"
                            min={2}
                            max={512}
                            value={form.fanoutThreshold}
                            onChange={(e) => updateField('fanoutThreshold', e.target.value)}
                            className={MONO_INPUT_CLS}
                          />
                        </div>
                      )}

                      {(form.mode === 'rate_burst' || form.mode === 'volume') && (
                        <>
                          <div>
                            <FieldLabel htmlFor="def-burst-multiplier" hint="1.5-100x">
                              burst_multiplier
                            </FieldLabel>
                            <input
                              id="def-burst-multiplier"
                              type="number"
                              step="0.5"
                              min={1.5}
                              max={100}
                              value={form.burstMultiplier}
                              onChange={(e) => updateField('burstMultiplier', e.target.value)}
                              className={MONO_INPUT_CLS}
                            />
                          </div>
                          <div>
                            <FieldLabel htmlFor="def-burst-floor" hint="1-1e12">
                              burst_floor
                            </FieldLabel>
                            <input
                              id="def-burst-floor"
                              type="number"
                              min={1}
                              max={1_000_000_000_000}
                              value={form.burstFloor}
                              onChange={(e) => updateField('burstFloor', e.target.value)}
                              className={MONO_INPUT_CLS}
                            />
                          </div>
                        </>
                      )}

                      <div>
                        <FieldLabel htmlFor="def-max-edges" hint="100-250000">
                          max_edges_per_tenant
                        </FieldLabel>
                        <input
                          id="def-max-edges"
                          type="number"
                          min={100}
                          max={250_000}
                          placeholder="50000"
                          value={form.maxEdgesPerTenant}
                          onChange={(e) => updateField('maxEdgesPerTenant', e.target.value)}
                          className={MONO_INPUT_CLS}
                        />
                      </div>
                    </div>

                    <label
                      htmlFor="def-fleet-damping"
                      className="flex cursor-pointer items-center gap-2 text-[11.5px] text-foreground"
                    >
                      <Checkbox
                        id="def-fleet-damping"
                        checked={form.fleetCommonDamping}
                        onCheckedChange={(checked) => updateField('fleetCommonDamping', checked === true)}
                      />
                      <span>Fleet-common damping</span>
                    </label>

                    {fieldErrors.thresholds && (
                      <p className="text-[11px] text-destructive">{fieldErrors.thresholds}</p>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </FormSheet>
  );
}

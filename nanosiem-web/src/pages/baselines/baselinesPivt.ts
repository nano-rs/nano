// SPDX-License-Identifier: AGPL-3.0-or-later
//
// What pivt knows and may do on the Baselines workspace (shared `usePivtPage`
// contract). Context is built purely from state and cache already held by the
// mounted Baselines page (zero extra fetches), strictly rank-blind (never
// exposes priorityScore), and bounded under 8 KB so `capPageContext` keeps
// full structured data intact.
import {
  definePivtAction,
  PAGE_CONTEXT_MAX_BYTES,
  PivtRefusal,
  type PivtActionSpec,
  type PivtPageContext,
} from '@/contexts/pivt-page';
import type {
  BaselineDefinitionItem,
  BaselineDefinitionMode,
  BaselineDefinitionSpec,
  BaselineEpisodeDetailResponse,
  BaselineEpisodeSummary,
  BaselineHealthResponse,
  BaselineWhereClause,
  RecordBaselineRulingRequest,
  UpdateBaselineDefinitionRequest,
} from '@/lib/api/baselines';
import { pivtApi } from '@/lib/api/pivt-api';

export type BaselinesWorkspaceTab = 'unusual' | 'baselines' | 'definitions' | 'rarity';

export const MAX_CONTEXT_EPISODES = 12;
export const MAX_CONTEXT_DEFINITIONS = 20;

const CONTEXT_SAFE_BUDGET_BYTES = PAGE_CONTEXT_MAX_BYTES - 1024;

const ALLOWED_FAMILIES = [
  'cloud_iam',
  'identity',
  'process',
  'web_api',
  'network',
  'file',
  'registry',
  'custom',
] as const;

const ALLOWED_MODES: BaselineDefinitionMode[] = [
  'categorical',
  'cardinality',
  'rate_burst',
  'volume',
];

const ALLOWED_VERDICTS = ['true_positive', 'benign', 'needs_review'] as const;
type EpisodeVerdict = (typeof ALLOWED_VERDICTS)[number];

const FORBIDDEN_CLASS_UIDS = new Set([2004, 2099]);

const ALLOWED_NORMALIZERS = new Set([
  'lower',
  'trim',
  'basename',
  'registered_domain',
  'cmdline_skeleton',
  'route_template',
  'public_ip',
  'cloud_principal',
  'ip_subnet',
  'email_domain',
  'file_path',
  'none',
]);

const ALLOWED_WHERE_OPS = new Set([
  'eq',
  'neq',
  'in',
  'not_in',
  'prefix',
  'suffix',
  'contains',
  'contains_any',
  'gt',
  'gte',
  'lt',
  'lte',
  'eq_field',
  'neq_field',
  'exists',
  'not_exists',
]);

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;

const TAB_LABELS: Record<BaselinesWorkspaceTab, string> = {
  unusual: 'Unusual activity',
  baselines: 'Explorer',
  definitions: 'Definitions',
  rarity: 'Rarity',
};

export interface BaselinesUnusualSnapshot {
  filters: {
    family: string;
    status: string;
    subject: string;
    windowHours: number;
    includeShadow: boolean;
  };
  episodes: BaselineEpisodeSummary[];
  total: number;
  shadowCount: number;
  baselineVersion: number | null;
  selectedEpisodeId: string | null;
  selectedEpisode: BaselineEpisodeSummary | null;
  health: BaselineHealthResponse | null;
}

export interface BaselinesDefinitionsSnapshot {
  filters: {
    origin: string;
    family: string;
    state: string;
    search: string;
  };
  definitions: BaselineDefinitionItem[];
  allDefinitions: BaselineDefinitionItem[];
  counts: {
    total: number;
    enabled: number;
    shadow: number;
    builtin: number;
    pack: number;
    custom: number;
  };
  selectedDefinition: BaselineDefinitionItem | null;
  isEditingFormOpen: boolean;
  health: BaselineHealthResponse | null;
}

export interface BaselinesPivtState {
  activeTab: BaselinesWorkspaceTab;
  supportsContinuous: boolean;
  controlsOpen: boolean;
  explorerSubject: string;
  explorerHost: string;
  unusual: BaselinesUnusualSnapshot | null;
  selectedEpisodeDetail: BaselineEpisodeDetailResponse | null;
  definitions: BaselinesDefinitionsSnapshot | null;
  health: BaselineHealthResponse | null;
}

function sourceLabel(origin: BaselineDefinitionItem['origin']): 'builtin' | 'pack' | 'custom' {
  if (origin === 'channel') return 'pack';
  return origin;
}

function deliveryLabel(def: Pick<BaselineDefinitionItem, 'enabled' | 'shadow'>): 'disabled' | 'shadow' | 'live' {
  if (!def.enabled) return 'disabled';
  return def.shadow ? 'shadow' : 'live';
}

function clipStr(s: string | null | undefined, max: number): string {
  if (!s) return '';
  return s.length <= max ? s : `${s.slice(0, max)}...`;
}

function formatWhereCompact(w: BaselineWhereClause): string {
  if (w.values && w.values.length > 0) {
    return `${w.field} ${w.op} [${w.values.join(', ')}]`;
  }
  if (w.value != null && w.value !== '') {
    return `${w.field} ${w.op} "${w.value}"`;
  }
  return `${w.field} ${w.op}`;
}

function episodeRow(ep: BaselineEpisodeSummary) {
  return {
    id: ep.id,
    title: clipStr(ep.title, 100),
    subject: clipStr(ep.primarySubject, 80),
    subject_kind: ep.primarySubjectKind,
    status: ep.status,
    coverage: ep.coverage,
    active_days: ep.activeDays,
    deviations: ep.deviationCount,
    max_surprise_bits: Number(ep.maxSurpriseBits.toFixed(1)),
    families: ep.families.slice(0, 3).join(', '),
    relations: ep.relations.slice(0, 3).join(', '),
    shadow: ep.shadow,
    privileged: ep.privileged,
    verdict: ep.triageVerdict ?? null,
  };
}

function selectedEpisodeSummary(
  ep: BaselineEpisodeSummary,
  detail: BaselineEpisodeDetailResponse | null,
) {
  const measurements = (detail?.measurements ?? []).slice(0, 6).map((m) =>
    `${m.relation}: ${clipStr(m.subject, 50)} -> ${clipStr(m.object, 60)} (${m.surpriseBits.toFixed(1)}b, obs=${m.observed})`,
  );
  return {
    id: ep.id,
    title: clipStr(ep.title, 140),
    subject: clipStr(ep.primarySubject, 100),
    subject_kind: ep.primarySubjectKind,
    status: ep.status,
    coverage: ep.coverage,
    active_days: ep.activeDays,
    deviation_count: ep.deviationCount,
    max_surprise_bits: Number(ep.maxSurpriseBits.toFixed(1)),
    families: ep.families.slice(0, 5),
    relations: ep.relations.slice(0, 5),
    shadow: ep.shadow,
    privileged: ep.privileged,
    entity_tier: ep.entityTier ?? null,
    entity_cohort: ep.entityCohort ?? null,
    triage_summary: ep.triageSummary ? clipStr(ep.triageSummary, 240) : null,
    triage_verdict: ep.triageVerdict ?? null,
    case_id: ep.caseId ?? null,
    suggested_rule_id: ep.suggestedRuleId ?? null,
    first_seen: ep.firstSeen,
    last_seen: ep.lastSeen,
    ...(measurements.length > 0 ? { measurements } : {}),
  };
}

function definitionRow(def: BaselineDefinitionItem) {
  return {
    id: def.slug,
    slug: def.slug,
    name: clipStr(def.name, 72),
    family: def.family,
    mode: def.mode,
    delivery: deliveryLabel(def),
    shadow: def.shadow,
    enabled: def.enabled,
    source: sourceLabel(def.origin),
    origin: def.origin,
    privileged: def.privileged,
  };
}

function selectedDefinitionSummary(def: BaselineDefinitionItem) {
  const spec = def.spec;
  return {
    id: def.slug,
    slug: def.slug,
    name: clipStr(def.name, 120),
    description: clipStr(def.description, 200),
    family: def.family,
    mode: def.mode,
    delivery: deliveryLabel(def),
    shadow: def.shadow,
    enabled: def.enabled,
    source: sourceLabel(def.origin),
    origin: def.origin,
    privileged: def.privileged,
    version: def.version,
    ...(spec
      ? {
          class_uids: spec.match.class_uids.slice(0, 8),
          source_types: (spec.match.source_types ?? []).slice(0, 6),
          where_clauses: (spec.match.where ?? []).slice(0, 6).map(formatWhereCompact),
          subject_field: spec.subject.fields.join(' | '),
          subject_kind: spec.subject.kind ?? 'host',
          subject_normalizer: spec.subject.normalizer ?? 'lower',
          object_field: spec.object ? spec.object.fields.join(spec.object.join ?? ' | ') : null,
          object_normalizer: spec.object?.normalizer ?? null,
          metric_field: spec.metric?.field ?? null,
          min_active_days: spec.thresholds?.min_active_days ?? null,
          surprise_floor_bits: spec.thresholds?.surprise_floor_bits ?? null,
        }
      : {}),
  };
}

function healthSummaryFrom(health: BaselineHealthResponse | null) {
  if (!health) return null;
  const ruled = health.overall.confirmed + health.overall.benignFp;
  const fpRate = ruled > 0 ? Number((health.overall.benignFp / ruled).toFixed(3)) : null;
  const autoSupRate =
    health.overall.totalTriaged > 0
      ? Number((health.overall.totalAutoSuppressed / health.overall.totalTriaged).toFixed(3))
      : null;
  const demotionCandidates = health.byRelation
    .filter((r) => !r.shadow && (r.recommendedShadowDemotion === true || r.recommendedAction === 'move_to_shadow'))
    .map((r) => r.relation);
  const noisyRelations = health.byRelation.filter((r) => r.noisy).map((r) => r.relation);
  return {
    window_days: health.windowDays,
    precision_at_escalation:
      health.overall.precisionAtEscalation != null
        ? Number(health.overall.precisionAtEscalation.toFixed(3))
        : null,
    fp_rate: fpRate,
    confirmed: health.overall.confirmed,
    benign_fp: health.overall.benignFp,
    total_escalated: health.overall.totalEscalated,
    total_triaged: health.overall.totalTriaged,
    total_auto_suppressed: health.overall.totalAutoSuppressed,
    auto_suppression_rate: autoSupRate,
    shadow_demotion_count: demotionCandidates.length,
    shadow_demotion_candidates: demotionCandidates.slice(0, 6),
    noisy_relations_count: noisyRelations.length,
    noisy_relations: noisyRelations.slice(0, 6),
    noisy_entities_count: health.noisyEntities.length,
    active_change_windows_count: health.activeChangeWindowsCount,
    active_agent_suppressions_count: health.activeAgentSuppressionsCount,
  };
}

const byteLength = (v: unknown) => new TextEncoder().encode(JSON.stringify(v)).length;

/**
 * Build a compact, rank-blind `< 8 KB` page context for `/baselines`.
 * Sheds trailing list items if necessary so `capPageContext` never has to drop `data`.
 */
export function buildBaselinesPageContext(state: BaselinesPivtState): PivtPageContext {
  const tabLabel = TAB_LABELS[state.activeTab];
  const unusual = state.unusual;
  const defs = state.definitions;
  const health = state.health ?? unusual?.health ?? defs?.health ?? null;

  const selectedEp =
    state.selectedEpisodeDetail?.episode ?? unusual?.selectedEpisode ?? null;
  const selectedDef = defs?.selectedDefinition ?? null;

  let title = `Baselines · ${tabLabel}`;
  let entity: PivtPageContext['entity'];
  let selection: PivtPageContext['selection'];

  if (state.activeTab === 'unusual' && selectedEp) {
    title = `Baselines · ${clipStr(selectedEp.primarySubject, 60)}`;
    entity = {
      kind: 'baseline_episode',
      id: selectedEp.id,
      name: clipStr(selectedEp.title, 100),
    };
    selection = { kind: 'baseline_episode', ids: [selectedEp.id] };
  } else if (state.activeTab === 'definitions' && selectedDef) {
    title = `Baselines · ${clipStr(selectedDef.name, 60)}`;
    entity = {
      kind: 'baseline_definition',
      id: selectedDef.slug,
      name: clipStr(selectedDef.name, 100),
    };
    selection = { kind: 'baseline_definition', ids: [selectedDef.slug] };
  }

  const facts: Array<{ label: string; value: string }> = [
    { label: 'tab', value: tabLabel },
  ];

  if (state.activeTab === 'unusual' && unusual) {
    facts.push({
      label: 'episodes',
      value: `${unusual.total} (${unusual.shadowCount} shadow)`,
    });
    if (selectedEp) {
      facts.push({
        label: 'focused',
        value: `${clipStr(selectedEp.primarySubject, 48)} (${selectedEp.status})`,
      });
    }
  } else if (state.activeTab === 'definitions' && defs) {
    facts.push({
      label: 'definitions',
      value: `${defs.counts.enabled} enabled, ${defs.counts.shadow} shadow, ${defs.counts.custom} custom`,
    });
    if (selectedDef) {
      facts.push({
        label: defs.isEditingFormOpen ? 'editing' : 'inspecting',
        value: `${selectedDef.slug} (${sourceLabel(selectedDef.origin)})`,
      });
    }
  } else if (state.activeTab === 'baselines') {
    if (state.explorerSubject) {
      facts.push({ label: 'subject', value: clipStr(state.explorerSubject, 60) });
    }
    if (state.explorerHost) {
      facts.push({ label: 'host', value: clipStr(state.explorerHost, 60) });
    }
  }

  const healthSummary = healthSummaryFrom(health);
  if (healthSummary?.precision_at_escalation != null) {
    facts.push({
      label: '30d prec',
      value: `${Math.round(healthSummary.precision_at_escalation * 100)}% (${healthSummary.confirmed}/${healthSummary.confirmed + healthSummary.benign_fp})`,
    });
  }
  if (healthSummary && healthSummary.shadow_demotion_count > 0) {
    facts.push({
      label: 'drift',
      value: `${healthSummary.shadow_demotion_count} demotion candidate${healthSummary.shadow_demotion_count === 1 ? '' : 's'}`,
    });
  }

  let visibleEpisodes = (unusual?.episodes ?? [])
    .slice(0, MAX_CONTEXT_EPISODES)
    .map(episodeRow);
  let visibleDefinitions = (defs?.definitions ?? defs?.allDefinitions ?? [])
    .slice(0, MAX_CONTEXT_DEFINITIONS)
    .map(definitionRow);

  const buildData = (): Record<string, unknown> => {
    const data: Record<string, unknown> = {
      active_tab: state.activeTab,
      supports_continuous: state.supportsContinuous,
      ...(state.controlsOpen ? { controls_sheet_open: true } : {}),
    };
    if (state.activeTab === 'unusual' && unusual) {
      data.filters = {
        family: unusual.filters.family,
        status: unusual.filters.status,
        subject: unusual.filters.subject || null,
        window_hours: unusual.filters.windowHours,
        include_shadow: unusual.filters.includeShadow,
      };
      data.episodes_total = unusual.total;
      data.shadow_episodes_count = unusual.shadowCount;
    } else if (state.activeTab === 'definitions' && defs) {
      data.filters = {
        origin: defs.filters.origin,
        family: defs.filters.family,
        state: defs.filters.state,
        search: defs.filters.search || null,
      };
      data.definition_counts = defs.counts;
      data.definition_form_open = defs.isEditingFormOpen;
    } else if (state.activeTab === 'baselines') {
      data.explorer = {
        subject: state.explorerSubject || null,
        host: state.explorerHost || null,
      };
    }

    if (selectedEp) {
      data.selected_episode = selectedEpisodeSummary(selectedEp, state.selectedEpisodeDetail);
    }
    if (visibleEpisodes.length > 0) {
      data.visible_episodes = visibleEpisodes;
    }
    if (selectedDef) {
      data.selected_definition = selectedDefinitionSummary(selectedDef);
    }
    if (visibleDefinitions.length > 0) {
      data.visible_definitions = visibleDefinitions;
    }
    if (healthSummary) {
      data.health_summary = healthSummary;
    }
    return data;
  };

  let ctx: PivtPageContext = {
    title,
    ...(entity ? { entity } : {}),
    facts: facts.slice(0, 6),
    ...(selection ? { selection } : {}),
    data: buildData(),
  };

  // Trim trailing list rows proactively if near the 8 KB wire budget so
  // `capPageContext` keeps selected item details and health summary intact.
  while (
    byteLength(ctx) > CONTEXT_SAFE_BUDGET_BYTES &&
    (visibleDefinitions.length > 4 || visibleEpisodes.length > 4)
  ) {
    if (visibleDefinitions.length >= visibleEpisodes.length && visibleDefinitions.length > 4) {
      visibleDefinitions = visibleDefinitions.slice(0, Math.max(4, visibleDefinitions.length - 4));
    } else if (visibleEpisodes.length > 4) {
      visibleEpisodes = visibleEpisodes.slice(0, Math.max(4, visibleEpisodes.length - 3));
    }
    ctx = { ...ctx, data: buildData() };
  }

  return ctx;
}

/** Contextual suggestion chips for the Baselines workspace (zero em-dashes). */
export function baselinesSuggestions(state: BaselinesPivtState): string[] {
  if (!state.supportsContinuous) {
    return [
      'What is the rarest process in my logs today?',
      'Surface unusual network targets in my logs',
    ];
  }
  const selectedEp =
    state.selectedEpisodeDetail?.episode ?? state.unusual?.selectedEpisode ?? null;
  if (state.activeTab === 'unusual' && selectedEp) {
    return [
      'Explain why this episode was flagged',
      'Check normal baseline and risk for this entity',
      'Should I rule this benign or true positive?',
      'Check baseline health and noisy relations',
    ];
  }
  if (state.activeTab === 'definitions') {
    const selectedDef = state.definitions?.selectedDefinition;
    if (selectedDef && selectedDef.origin === 'custom') {
      return [
        `Test and tune ${selectedDef.slug} against real logs`,
        'Create a custom baseline from my real logs',
        'Check baseline health and noisy relations',
        'Explain what my active custom baselines monitor',
      ];
    }
    return [
      'Create a custom baseline from my real logs',
      'Tune or update one of my custom baselines',
      'Check baseline health and noisy relations',
      'Explain what my active custom baselines monitor',
    ];
  }
  if (state.activeTab === 'baselines') {
    return [
      'Check normal behavior and risk for an entity',
      'Explain why the top unusual episode was flagged',
      'Create a custom baseline from my real logs',
    ];
  }
  if (state.activeTab === 'rarity') {
    return [
      'What is the rarest process in my logs today?',
      'Surface unusual network targets in my logs',
      'Explain why the top unusual episode was flagged',
    ];
  }
  return [
    'Explain why the top unusual episode was flagged',
    'Create a custom baseline from my real logs',
    'Check baseline health and noisy relations',
    'Tune or update one of my custom baselines',
  ];
}

// =============================================================================
// Spec validation helpers (client-side pre-flight before Confirmation card)
// =============================================================================

export function parseAndValidateBaselineSpec(
  rawSpecJson: string,
  mode: BaselineDefinitionMode,
): BaselineDefinitionSpec {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawSpecJson);
  } catch {
    throw new PivtRefusal('`spec_json` is not valid JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PivtRefusal('`spec_json` must be a JSON object.');
  }
  const obj = parsed as Record<string, unknown>;

  const matchObj = obj.match;
  if (!matchObj || typeof matchObj !== 'object' || Array.isArray(matchObj)) {
    throw new PivtRefusal('`spec_json.match` is required.');
  }
  const matchRec = matchObj as Record<string, unknown>;
  const classUids = matchRec.class_uids;
  if (!Array.isArray(classUids) || classUids.length === 0) {
    throw new PivtRefusal('`spec_json.match.class_uids` must contain at least one OCSF class_uid.');
  }
  for (const uid of classUids) {
    if (typeof uid !== 'number' || !Number.isInteger(uid) || uid <= 0) {
      throw new PivtRefusal('Every entry in `match.class_uids` must be a positive integer.');
    }
    if (FORBIDDEN_CLASS_UIDS.has(uid)) {
      throw new PivtRefusal(
        `OCSF class_uid ${uid} is forbidden for baselines (detection findings and deviations cannot baseline themselves).`,
      );
    }
  }

  if (matchRec.where !== undefined) {
    if (!Array.isArray(matchRec.where)) {
      throw new PivtRefusal('`spec_json.match.where` must be an array of clauses.');
    }
    for (const clause of matchRec.where) {
      if (!clause || typeof clause !== 'object' || Array.isArray(clause)) {
        throw new PivtRefusal('Every `match.where` entry must be an object.');
      }
      const c = clause as Record<string, unknown>;
      if (typeof c.field !== 'string' || !c.field.trim()) {
        throw new PivtRefusal('Every `match.where` clause requires a non-empty `field`.');
      }
      if (typeof c.op !== 'string' || !ALLOWED_WHERE_OPS.has(c.op)) {
        throw new PivtRefusal(`Unsupported where operator "${String(c.op)}".`);
      }
    }
  }

  const subjectObj = obj.subject;
  if (!subjectObj || typeof subjectObj !== 'object' || Array.isArray(subjectObj)) {
    throw new PivtRefusal('`spec_json.subject` is required.');
  }
  const subjectRec = subjectObj as Record<string, unknown>;
  if (
    !Array.isArray(subjectRec.fields) ||
    subjectRec.fields.length === 0 ||
    subjectRec.fields.some((f) => typeof f !== 'string' || !f.trim())
  ) {
    throw new PivtRefusal('`spec_json.subject.fields` must contain at least one OCSF field path.');
  }
  if (
    subjectRec.normalizer !== undefined &&
    (typeof subjectRec.normalizer !== 'string' || !ALLOWED_NORMALIZERS.has(subjectRec.normalizer))
  ) {
    throw new PivtRefusal(`Unknown subject normalizer "${String(subjectRec.normalizer)}".`);
  }

  const objectObj = obj.object;
  if (objectObj !== undefined && objectObj !== null) {
    if (typeof objectObj !== 'object' || Array.isArray(objectObj)) {
      throw new PivtRefusal('`spec_json.object` must be an object when provided.');
    }
    const objectRec = objectObj as Record<string, unknown>;
    if (
      !Array.isArray(objectRec.fields) ||
      objectRec.fields.length === 0 ||
      objectRec.fields.some((f) => typeof f !== 'string' || !f.trim())
    ) {
      throw new PivtRefusal('`spec_json.object.fields` must contain at least one OCSF field path.');
    }
    if (
      objectRec.normalizer !== undefined &&
      (typeof objectRec.normalizer !== 'string' || !ALLOWED_NORMALIZERS.has(objectRec.normalizer))
    ) {
      throw new PivtRefusal(`Unknown object normalizer "${String(objectRec.normalizer)}".`);
    }
  } else if (mode === 'categorical' || mode === 'cardinality') {
    throw new PivtRefusal(`Mode "${mode}" requires \`spec_json.object.fields\`.`);
  }

  const metricObj = obj.metric;
  if (metricObj !== undefined && metricObj !== null) {
    if (typeof metricObj !== 'object' || Array.isArray(metricObj)) {
      throw new PivtRefusal('`spec_json.metric` must be an object when provided.');
    }
    const metricRec = metricObj as Record<string, unknown>;
    if (typeof metricRec.field !== 'string' || !metricRec.field.trim()) {
      throw new PivtRefusal('`spec_json.metric.field` must be a non-empty OCSF field path.');
    }
  } else if (mode === 'volume') {
    throw new PivtRefusal('Mode "volume" requires `spec_json.metric.field`.');
  }

  return obj as unknown as BaselineDefinitionSpec;
}

function pairDescription(spec: BaselineDefinitionSpec): string {
  const subj = spec.subject.fields.join(' | ');
  if (spec.object?.fields?.length) {
    const objJoin = spec.object.join ?? ' | ';
    const norm = spec.object.normalizer ? ` (${spec.object.normalizer})` : '';
    return `${subj} -> ${spec.object.fields.join(objJoin)}${norm}`;
  }
  if (spec.metric?.field) {
    return `${subj} -> metric:${spec.metric.field}`;
  }
  return subj;
}

// =============================================================================
// Confirmed page actions
// =============================================================================

export interface BaselinesTargets {
  supportsContinuous: () => boolean;
  canRuleEpisode: () => boolean;
  visibleDefinitions: () => BaselineDefinitionItem[];
  focusedDefinition: () => BaselineDefinitionItem | null;
  visibleEpisodes: () => BaselineEpisodeSummary[];
  focusedEpisode: () => BaselineEpisodeSummary | null;
  onDefinitionsChanged?: () => void;
  onEpisodesChanged?: () => void;
}

function normalizeSlugInput(raw: string): string {
  return raw.trim().toLowerCase().replace(/^custom\./, '');
}

function resolveDefinition(
  t: BaselinesTargets,
  rawSlug?: string,
): BaselineDefinitionItem {
  const focused = t.focusedDefinition();
  const visible = t.visibleDefinitions();
  const lookup = (slug: string): BaselineDefinitionItem | undefined => {
    const trimmed = slug.trim();
    const stripped = trimmed.replace(/^custom\./, '');
    if (focused && (focused.slug === trimmed || focused.slug === stripped)) {
      return focused;
    }
    return visible.find((d) => d.slug === trimmed || d.slug === stripped);
  };

  if (rawSlug && rawSlug.trim()) {
    const match = lookup(rawSlug);
    if (!match) {
      throw new PivtRefusal(
        `Baseline definition "${rawSlug.trim()}" is not visible on this page. Open the Definitions tab or clear filters first.`,
      );
    }
    return match;
  }
  if (focused) return focused;
  throw new PivtRefusal(
    'Open a baseline definition or specify the slug of a definition shown on this page.',
  );
}

function resolveEpisode(t: BaselinesTargets, episodeId?: string): BaselineEpisodeSummary {
  const focused = t.focusedEpisode();
  const visible = t.visibleEpisodes();
  if (episodeId && episodeId.trim()) {
    const id = episodeId.trim();
    if (focused && focused.id === id) return focused;
    const match = visible.find((ep) => ep.id === id);
    if (!match) {
      throw new PivtRefusal(`Episode "${id}" is not visible on this page.`);
    }
    return match;
  }
  if (focused) return focused;
  throw new PivtRefusal(
    'Open an episode first or specify the episode_id of an episode shown on this page.',
  );
}

interface CreateDefinitionParams {
  slug: string;
  name: string;
  description?: string;
  family: string;
  mode?: BaselineDefinitionMode;
  shadow?: boolean;
  enabled?: boolean;
  privileged?: boolean;
  spec_json: string;
  // Bound internal fields
  _parsedSpec?: BaselineDefinitionSpec;
}

interface UpdateDefinitionParams {
  slug?: string;
  name?: string;
  description?: string;
  family?: string;
  mode?: BaselineDefinitionMode;
  enabled?: boolean;
  shadow?: boolean;
  privileged?: boolean;
  spec_json?: string;
  // Bound internal fields
  _targetSlug?: string;
  _targetName?: string;
  _targetOrigin?: BaselineDefinitionItem['origin'];
  _beforeSpec?: string;
  _afterSpec?: string;
  _patch?: UpdateBaselineDefinitionRequest;
}

interface DeleteDefinitionParams {
  slug?: string;
  _targetSlug?: string;
  _targetName?: string;
  _targetFamily?: string;
  _targetMode?: BaselineDefinitionMode;
}

interface RuleEpisodeParams {
  episode_id?: string;
  verdict: EpisodeVerdict;
  reason?: string;
  create_suppression?: boolean;
  suppression_ttl_days?: number;
  noise_category?: string;
  // Bound internal fields
  _episodeId?: string;
  _subject?: string;
  _title?: string;
}

export function baselinesActions(t: BaselinesTargets): PivtActionSpec[] {
  const createDefinition = definePivtAction<CreateDefinitionParams>({
    name: 'baselines.create_definition',
    description:
      'Create a new custom OCSF baseline definition (defaults to shadow soak mode). Always validate spec_json with validate_baseline_definition against real logs first.',
    params: {
      slug: {
        type: 'string',
        description: 'Unique lowercase slug ([a-z0-9_-], without custom. prefix)',
        required: true,
        maxLength: 64,
      },
      name: {
        type: 'string',
        description: 'Human-readable baseline name',
        required: true,
        maxLength: 120,
      },
      description: {
        type: 'string',
        description: 'Short description of what this baseline monitors',
        maxLength: 300,
      },
      family: {
        type: 'enum',
        description: 'Signal family',
        required: true,
        values: [...ALLOWED_FAMILIES],
      },
      mode: {
        type: 'enum',
        description: 'Statistical scoring mode (default categorical)',
        values: [...ALLOWED_MODES],
      },
      shadow: {
        type: 'boolean',
        description: 'Run in shadow soak mode without paging (default true)',
      },
      enabled: {
        type: 'boolean',
        description: 'Enable baseline on creation (default true)',
      },
      privileged: {
        type: 'boolean',
        description: 'Mark as privileged operation lane (default false)',
      },
      spec_json: {
        type: 'string',
        description: 'Validated JSON BaselineDefinitionSpec (match, subject, optional object/metric/thresholds)',
        required: true,
        maxLength: 4000,
      },
    },
    permission: ['prevalence:view', 'detections:create'],
    available: () => t.supportsContinuous(),
    mutates: true,
    bind: (p) => {
      const rawSlug = p.slug.trim();
      if (rawSlug.startsWith('custom.')) {
        throw new PivtRefusal('Omit the "custom." prefix from slug; nano adds it automatically.');
      }
      const slug = normalizeSlugInput(rawSlug);
      if (!SLUG_RE.test(slug)) {
        throw new PivtRefusal(
          'Slug must be 2 to 63 lowercase letters, digits, hyphens, or underscores starting with a letter or digit.',
        );
      }
      if (t.visibleDefinitions().some((d) => d.slug === slug)) {
        throw new PivtRefusal(
          `A baseline definition with slug "${slug}" already exists. Use baselines.update_definition or pick a different slug.`,
        );
      }
      const name = p.name.trim();
      if (!name) throw new PivtRefusal('Baseline name must not be empty.');
      const family = p.family.trim().toLowerCase();
      if (!ALLOWED_FAMILIES.includes(family as (typeof ALLOWED_FAMILIES)[number])) {
        throw new PivtRefusal(`Unsupported family "${p.family}".`);
      }
      const mode: BaselineDefinitionMode = p.mode ?? 'categorical';
      if (!ALLOWED_MODES.includes(mode)) {
        throw new PivtRefusal(`Unsupported scoring mode "${String(p.mode)}".`);
      }
      const parsedSpec = parseAndValidateBaselineSpec(p.spec_json, mode);
      return {
        ...p,
        slug,
        name,
        description: p.description?.trim() ?? '',
        family,
        mode,
        shadow: p.shadow ?? true,
        enabled: p.enabled ?? true,
        privileged: p.privileged ?? false,
        _parsedSpec: parsedSpec,
      };
    },
    preview: (p) => {
      const spec = p._parsedSpec;
      const delivery = !p.enabled
        ? 'disabled'
        : p.shadow
          ? 'shadow (soak warmup)'
          : 'live (active)';
      const rows: Array<[string, string]> = [
        ['slug', `custom.${p.slug}`],
        ['family', p.family],
        ['mode', p.mode ?? 'categorical'],
        ['delivery', delivery],
        ['privileged', p.privileged ? 'yes' : 'no'],
      ];
      if (spec) {
        rows.push(['class_uids', spec.match.class_uids.join(', ')]);
        if (spec.match.source_types && spec.match.source_types.length > 0) {
          rows.push(['source_types', spec.match.source_types.join(', ')]);
        }
        rows.push(['pair', pairDescription(spec)]);
        if (spec.match.where && spec.match.where.length > 0) {
          rows.push(['where', spec.match.where.map(formatWhereCompact).join('; ')]);
        }
        if (spec.thresholds && Object.keys(spec.thresholds).length > 0) {
          rows.push(['thresholds', JSON.stringify(spec.thresholds)]);
        }
        if (spec.limits && Object.keys(spec.limits).length > 0) {
          rows.push(['limits', JSON.stringify(spec.limits)]);
        }
      }
      return {
        summary: `Create custom baseline ${p.name} (${p.shadow ? 'shadow soak' : 'live'})`,
        rows,
        ...(spec
          ? { diff: { before: '', after: JSON.stringify(spec, null, 2), lang: 'json' } }
          : {}),
      };
    },
    run: async (p) => {
      const spec = p._parsedSpec ?? parseAndValidateBaselineSpec(p.spec_json, p.mode ?? 'categorical');
      const created = await pivtApi.createBaselineDefinition({
        slug: p.slug,
        name: p.name,
        description: p.description || undefined,
        family: p.family,
        mode: p.mode ?? 'categorical',
        privileged: p.privileged ?? false,
        enabled: p.enabled ?? true,
        shadow: p.shadow ?? true,
        spec,
      });
      t.onDefinitionsChanged?.();
      const delivery = !created.enabled ? 'disabled' : created.shadow ? 'shadow' : 'live';
      return {
        summary: `Created custom baseline ${created.name} (custom.${created.slug}, ${delivery})`,
        href: '/baselines?tab=definitions',
      };
    },
  });

  const updateDefinition = definePivtAction<UpdateDefinitionParams>({
    name: 'baselines.update_definition',
    description:
      'Update a visible baseline definition. Custom definitions support spec, metadata, enabled, and shadow updates; built-in and pack definitions allow toggling enabled or shadow only.',
    params: {
      slug: {
        type: 'string',
        description: 'Slug of a baseline definition shown on this page (omit to use the open definition)',
        maxLength: 64,
      },
      name: {
        type: 'string',
        description: 'Updated name (custom baselines only)',
        maxLength: 120,
      },
      description: {
        type: 'string',
        description: 'Updated description (custom baselines only)',
        maxLength: 300,
      },
      family: {
        type: 'enum',
        description: 'Updated family (custom baselines only)',
        values: [...ALLOWED_FAMILIES],
      },
      mode: {
        type: 'enum',
        description: 'Updated scoring mode (custom baselines only)',
        values: [...ALLOWED_MODES],
      },
      enabled: {
        type: 'boolean',
        description: 'Enable or disable this baseline',
      },
      shadow: {
        type: 'boolean',
        description: 'Set true for shadow soak mode or false for live delivery',
      },
      privileged: {
        type: 'boolean',
        description: 'Mark or unmark privileged lane (custom baselines only)',
      },
      spec_json: {
        type: 'string',
        description: 'Full updated JSON BaselineDefinitionSpec (custom baselines only; validate first)',
        maxLength: 4000,
      },
    },
    permission: ['prevalence:view', 'detections:edit'],
    available: () => t.supportsContinuous(),
    mutates: true,
    bind: (p) => {
      const target = resolveDefinition(t, p.slug);
      const wantsCustomOnlyEdit =
        p.name !== undefined ||
        p.description !== undefined ||
        p.family !== undefined ||
        p.mode !== undefined ||
        p.privileged !== undefined ||
        p.spec_json !== undefined;

      if (target.origin !== 'custom' && wantsCustomOnlyEdit) {
        const originWord = target.origin === 'builtin' ? 'Built-in' : 'Pack';
        throw new PivtRefusal(
          `${originWord} baseline "${target.slug}" only allows toggling enabled or shadow delivery mode. Clone it as a custom baseline to change its spec or metadata.`,
        );
      }

      const patch: UpdateBaselineDefinitionRequest = {};
      if (p.enabled !== undefined) patch.enabled = p.enabled;
      if (p.shadow !== undefined) patch.shadow = p.shadow;
      if (p.name !== undefined) {
        const trimmed = p.name.trim();
        if (!trimmed) throw new PivtRefusal('Baseline name must not be empty.');
        patch.name = trimmed;
      }
      if (p.description !== undefined) patch.description = p.description.trim();
      if (p.family !== undefined) patch.family = p.family.trim().toLowerCase();
      if (p.mode !== undefined) patch.mode = p.mode;
      if (p.privileged !== undefined) patch.privileged = p.privileged;

      let beforeSpec: string | undefined;
      let afterSpec: string | undefined;
      if (p.spec_json !== undefined) {
        const effectiveMode = p.mode ?? target.mode;
        const validatedSpec = parseAndValidateBaselineSpec(p.spec_json, effectiveMode);
        patch.spec = validatedSpec;
        beforeSpec = target.spec ? JSON.stringify(target.spec, null, 2) : '{}';
        afterSpec = JSON.stringify(validatedSpec, null, 2);
      }

      if (Object.keys(patch).length === 0) {
        throw new PivtRefusal('Specify at least one field to update on this baseline definition.');
      }

      return {
        ...p,
        slug: target.slug,
        _targetSlug: target.slug,
        _targetName: target.name,
        _targetOrigin: target.origin,
        _beforeSpec: beforeSpec,
        _afterSpec: afterSpec,
        _patch: patch,
      };
    },
    preview: (p) => {
      const patch = p._patch ?? {};
      const originWord =
        p._targetOrigin === 'custom'
          ? 'custom'
          : p._targetOrigin === 'channel'
            ? 'pack'
            : 'built-in';
      const rows: Array<[string, string]> = [
        ['slug', p._targetOrigin === 'custom' ? `custom.${p._targetSlug}` : (p._targetSlug ?? '')],
        ['source', originWord],
      ];
      if (patch.name !== undefined) rows.push(['name', patch.name]);
      if (patch.family !== undefined) rows.push(['family', patch.family]);
      if (patch.mode !== undefined) rows.push(['mode', patch.mode]);
      if (patch.enabled !== undefined) rows.push(['enabled', patch.enabled ? 'enabled' : 'disabled']);
      if (patch.shadow !== undefined) {
        rows.push(['delivery', patch.shadow ? 'shadow (soak)' : 'live (active)']);
      }
      if (patch.privileged !== undefined) {
        rows.push(['privileged', patch.privileged ? 'true' : 'false']);
      }
      if (patch.spec) {
        rows.push(['class_uids', patch.spec.match.class_uids.join(', ')]);
        rows.push(['pair', pairDescription(patch.spec)]);
      }
      return {
        summary: `Update ${originWord} baseline ${p._targetName ?? p._targetSlug ?? ''}`,
        rows,
        ...(p._beforeSpec !== undefined && p._afterSpec !== undefined
          ? { diff: { before: p._beforeSpec, after: p._afterSpec, lang: 'json' } }
          : {}),
      };
    },
    run: async (p) => {
      if (!p._targetSlug || !p._patch) {
        throw new Error('No baseline update is bound to this card.');
      }
      resolveDefinition(t, p._targetSlug);
      const updated = await pivtApi.updateBaselineDefinition(p._targetSlug, p._patch);
      t.onDefinitionsChanged?.();
      return {
        summary: `Updated ${updated.name} (${deliveryLabel(updated)})`,
        href: '/baselines?tab=definitions',
      };
    },
  });

  const deleteDefinition = definePivtAction<DeleteDefinitionParams>({
    name: 'baselines.delete_definition',
    description:
      'Permanently delete a custom baseline definition shown on this page (refuses built-in and pack baselines).',
    params: {
      slug: {
        type: 'string',
        description: 'Slug of the custom baseline to delete (omit to use the open custom definition)',
        maxLength: 64,
      },
    },
    permission: ['prevalence:view', 'detections:delete'],
    available: () => t.supportsContinuous(),
    mutates: true,
    bind: (p) => {
      const target = resolveDefinition(t, p.slug);
      if (target.origin !== 'custom') {
        const originWord = target.origin === 'builtin' ? 'built-in' : 'pack';
        throw new PivtRefusal(
          `Cannot delete ${originWord} baseline "${target.slug}". Disable it or move it to shadow mode instead.`,
        );
      }
      return {
        slug: target.slug,
        _targetSlug: target.slug,
        _targetName: target.name,
        _targetFamily: target.family,
        _targetMode: target.mode,
      };
    },
    preview: (p) => ({
      summary: `Delete custom baseline ${p._targetName ?? p._targetSlug ?? ''}`,
      rows: [
        ['slug', `custom.${p._targetSlug ?? ''}`],
        ['family', p._targetFamily ?? ''],
        ['mode', p._targetMode ?? ''],
        ['note', 'Historical deviations stay queryable, but no new baselines will be learned.'],
      ],
    }),
    run: async (p) => {
      if (!p._targetSlug) throw new Error('No custom baseline is bound to this card.');
      const target = resolveDefinition(t, p._targetSlug);
      if (target.origin !== 'custom') {
        throw new Error(`Refusing to delete non-custom baseline ${target.slug}.`);
      }
      await pivtApi.deleteBaselineDefinition(p._targetSlug);
      t.onDefinitionsChanged?.();
      return {
        summary: `Deleted custom baseline ${p._targetName ?? p._targetSlug}`,
        href: '/baselines?tab=definitions',
      };
    },
  });

  const ruleEpisode = definePivtAction<RuleEpisodeParams>({
    name: 'baselines.rule_episode',
    description:
      'Record an analyst ruling (true_positive, benign, or needs_review) on an open or visible unusual baseline episode.',
    params: {
      episode_id: {
        type: 'string',
        description: 'Episode ID shown on this page (omit to use the currently open episode)',
        maxLength: 64,
      },
      verdict: {
        type: 'enum',
        description: 'Analyst verdict for calibration and triage',
        required: true,
        values: [...ALLOWED_VERDICTS],
      },
      reason: {
        type: 'string',
        description: 'Short justification recorded with the ruling',
        maxLength: 500,
      },
      create_suppression: {
        type: 'boolean',
        description: 'When verdict is benign, also create a temporary suppression rule',
      },
      suppression_ttl_days: {
        type: 'number',
        description: 'Suppression TTL in days (1 to 90, default 14) when create_suppression is true',
      },
      noise_category: {
        type: 'string',
        description: 'Optional noise category when creating a suppression (e.g. scheduled_job, ci_deploy)',
        maxLength: 64,
      },
    },
    permission: 'prevalence:view',
    available: () => t.supportsContinuous() && t.canRuleEpisode(),
    mutates: true,
    bind: (p) => {
      const ep = resolveEpisode(t, p.episode_id);
      if (!ALLOWED_VERDICTS.includes(p.verdict)) {
        throw new PivtRefusal(`Invalid verdict "${String(p.verdict)}".`);
      }
      if (p.create_suppression && p.verdict !== 'benign') {
        throw new PivtRefusal('Suppressions can only be created when ruling an episode as benign.');
      }
      let ttlDays: number | undefined;
      if (p.create_suppression) {
        const raw = p.suppression_ttl_days ?? 14;
        if (!Number.isFinite(raw) || raw < 1 || raw > 90) {
          throw new PivtRefusal('suppression_ttl_days must be between 1 and 90 days.');
        }
        ttlDays = Math.round(raw);
      }
      return {
        ...p,
        episode_id: ep.id,
        reason: p.reason?.trim() || undefined,
        suppression_ttl_days: ttlDays,
        noise_category: p.noise_category?.trim() || undefined,
        _episodeId: ep.id,
        _subject: ep.primarySubject,
        _title: ep.title,
      };
    },
    preview: (p) => {
      const verdictLabel = p.verdict.replace('_', ' ');
      const rows: Array<[string, string]> = [
        ['episode', p._episodeId ?? ''],
        ['subject', p._subject ?? ''],
        ['verdict', verdictLabel],
      ];
      if (p.reason) rows.push(['reason', clipStr(p.reason, 180)]);
      if (p.create_suppression) {
        rows.push([
          'suppression',
          `create ${p.suppression_ttl_days ?? 14}d suppression${p.noise_category ? ` (${p.noise_category})` : ''}`,
        ]);
      }
      return {
        summary: `Record ${verdictLabel} ruling on ${p._subject ?? 'this episode'}`,
        rows,
      };
    },
    run: async (p) => {
      if (!p._episodeId) throw new Error('No episode is bound to this card.');
      resolveEpisode(t, p._episodeId);
      const body: RecordBaselineRulingRequest = {
        verdict: p.verdict,
        ...(p.reason ? { reason: p.reason } : {}),
        ...(p.create_suppression
          ? {
              createSuppression: true,
              suppressionTtlDays: p.suppression_ttl_days ?? 14,
              ...(p.reason ? { suppressionReason: p.reason } : {}),
              ...(p.noise_category ? { noiseCategory: p.noise_category } : {}),
            }
          : {}),
      };
      const res = await pivtApi.recordBaselineEpisodeVerdict(p._episodeId, body);
      t.onEpisodesChanged?.();
      return {
        summary: `Recorded ${res.verdict.replace('_', ' ')} ruling on ${p._subject ?? p._episodeId}${res.suppressionId ? ' (suppression created)' : ''}`,
        href: `/baselines?episode=${encodeURIComponent(p._episodeId)}`,
      };
    },
  });

  return [createDefinition, updateDefinition, deleteDefinition, ruleEpisode];
}

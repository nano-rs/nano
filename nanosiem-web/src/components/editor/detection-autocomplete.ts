// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * CodeMirror 6 autocomplete integration for detection rules
 * Wraps existing yaml-autocomplete.ts and query-autocomplete.ts utilities
 */
import {
  autocompletion,
  CompletionContext,
  CompletionResult,
  Completion,
  snippetCompletion,
} from '@codemirror/autocomplete';
import { Extension } from '@codemirror/state';
import { isInYamlSection } from './detection-language';
import {
  getMitreTactics,
  getMitreTechniques,
  type AutocompleteOption as YamlOption,
} from '@/lib/yaml-autocomplete';
import {
  getQueryAutocompleteSuggestions,
  type AutocompleteOption as QueryOption,
} from '@/lib/query-autocomplete';
import {
  completionRange,
  completionValidFor,
  valueCompletionApply,
  valueOptionsAfterTyping,
  type CompletionRange,
} from './search-autocomplete';
import { api } from '@/lib/api';
import { fieldCompletionType } from '@/lib/field-suggestion-ranking';
import {
  schemaField,
  toSchemaProfile,
  type SchemaProfileId,
} from '@/lib/schema-fields';

// Active schema profile for profile-dependent suggestions (risk_entity).
// Primed once from `/api/schema/fields` when the extension is created. Until
// that answers it stays null and only profile-neutral choices are offered: a
// risk_entity value is persisted into the rule, so it must never be a guess.
let activeSchemaProfile: SchemaProfileId | null = null;
let schemaProfilePrimed = false;

function primeSchemaProfile(): void {
  if (schemaProfilePrimed) return;
  schemaProfilePrimed = true;
  api
    .getSchemaFields()
    .then((resp) => {
      activeSchemaProfile = toSchemaProfile(resp?.schema);
    })
    .catch(() => {
      schemaProfilePrimed = false;
    });
}

/** Test seam: pin the profile without a network round trip. */
export function setDetectionAutocompleteProfile(profile: SchemaProfileId): void {
  activeSchemaProfile = profile;
  schemaProfilePrimed = true;
}

/** `risk_entity` choices for a profile (NAN-4903: profile-aware field map).
 *  An unresolved profile gets only the profile-neutral `auto-detect`. */
export function riskEntityOptions(profile: SchemaProfileId | null): YamlOption[] {
  if (profile === null) {
    return [{ value: 'auto-detect', label: 'Auto-detect', description: 'Entity field picked per event' }];
  }
  const srcIp = schemaField(profile, 'srcIp');
  const user = schemaField(profile, 'user');
  // UDM keeps its flat `hostname` alias; OCSF names the device column.
  const host = profile === 'udm' ? 'hostname' : schemaField(profile, 'host');
  const destIp = schemaField(profile, 'destIp');
  const processName = schemaField(profile, 'processName');
  return [
    { value: 'auto-detect', label: 'Auto-detect', description: `${srcIp} → ${user} → ${host}` },
    { value: srcIp, label: srcIp, description: 'Source IP address' },
    { value: user, label: user, description: 'Username' },
    { value: host, label: host, description: 'Host name' },
    { value: destIp, label: destIp, description: 'Destination IP' },
    { value: processName, label: processName, description: 'Process name' },
  ];
}

export interface DetectionAutocompleteOptions {
  /** True only on nano/spool deployments that expose continuous baselines & `dataset: deviations`. */
  continuousBaselines?: boolean;
}

const DATASET_BASE_OPTIONS: YamlOption[] = [
  { value: 'logs', label: 'Logs', description: 'OCSF events (default)' },
  { value: 'spans', label: 'Traces', description: 'OTLP spans (scheduled-only)' },
  { value: 'metrics', label: 'Metrics', description: 'OTLP metrics (scheduled-only)' },
  { value: 'risk', label: 'Risk', description: 'Accumulated entity risk (scheduled-only; rules cannot add risk)' },
];

const DATASET_DEVIATIONS_OPTION: YamlOption = {
  value: 'deviations',
  label: 'Deviations',
  description: 'nano/spool baseline measurements (scheduled-only; never reference deviation.rank or deviation.priority_score)',
};

export function getDatasetYamlOptions(continuousBaselines: boolean): YamlOption[] {
  return continuousBaselines
    ? [...DATASET_BASE_OPTIONS, DATASET_DEVIATIONS_OPTION]
    : DATASET_BASE_OPTIONS;
}

// YAML field value options (static fields)
export const YAML_FIELD_OPTIONS: Record<string, YamlOption[]> = {
  severity: [
    { value: 'critical', label: 'Critical', description: 'Immediate action required' },
    { value: 'high', label: 'High', description: 'Urgent attention needed' },
    { value: 'medium', label: 'Medium', description: 'Standard priority' },
    { value: 'low', label: 'Low', description: 'Low priority' },
    { value: 'informational', label: 'Informational', description: 'Context only, no action needed' },
  ],
  mode: [
    { value: 'staging', label: 'Staging', description: 'Development/testing - not executed' },
    { value: 'live', label: 'Live', description: 'Runs but does not create alerts' },
    { value: 'alerting', label: 'Alerting', description: 'Runs and creates alerts on matches' },
    { value: 'paused', label: 'Paused', description: 'Temporarily stopped - was alerting/live' },
  ],
  detection_mode: [
    { value: 'realtime', label: 'Real-time', description: 'Fast detection (10-30s latency)' },
    { value: 'scheduled', label: 'Scheduled', description: 'Cron-based execution' },
  ],
  // NAN-1561/NAN-1805: dataset the rule queries. Non-logs values are scheduled-only.
  // `deviations` is appended dynamically via `getDatasetYamlOptions(continuousBaselines)`.
  dataset: DATASET_BASE_OPTIONS,
  alert_mode: [
    { value: 'grouped', label: 'Grouped', description: 'All matches → 1 alert (default)' },
    { value: 'per_event', label: 'Per Event', description: 'Each match → its own alert (vendor pass-through)' },
  ],
  risk_score: [
    { value: 'auto', label: 'Auto', description: 'Calculated from severity' },
    { value: '90', label: '90', description: 'Critical risk' },
    { value: '70', label: '70', description: 'High risk' },
    { value: '50', label: '50', description: 'Medium risk' },
    { value: '30', label: '30', description: 'Low risk' },
  ],
  // NAN-4903: the entity columns follow the deployment's schema profile.
  get risk_entity() {
    return riskEntityOptions(activeSchemaProfile);
  },
  schedule: [
    { value: '*/30 * * * * *', label: 'Every 30 seconds', description: '6-field cron (with seconds)' },
    { value: '*/1 * * * *', label: 'Every 1 minute', description: 'Default schedule' },
    { value: '*/2 * * * *', label: 'Every 2 minutes', description: 'Light-frequency polling' },
    { value: '*/5 * * * *', label: 'Every 5 minutes', description: 'Standard detection interval' },
    { value: '*/10 * * * *', label: 'Every 10 minutes', description: 'Moderate-frequency polling' },
    { value: '*/15 * * * *', label: 'Every 15 minutes', description: 'Quarter-hour interval' },
    { value: '*/30 * * * *', label: 'Every 30 minutes', description: 'Half-hour interval' },
    { value: '0 * * * *', label: 'Every hour', description: 'Hourly execution' },
  ],
  lookback: [
    { value: '15m', label: '15 minutes', description: 'Default lookback' },
    { value: '1h', label: '1 hour', description: 'Short-term analysis' },
    { value: '6h', label: '6 hours', description: 'Medium-term analysis' },
    { value: '24h', label: '24 hours', description: 'Daily analysis (for prevalence)' },
    { value: '7d', label: '7 days', description: 'Weekly analysis' },
  ],
};

/**
 * Get options for a YAML field (handles dynamic MITRE data and capability gates)
 */
export function getYamlFieldOptions(
  field: string,
  continuousBaselines = false,
): YamlOption[] | null {
  if (field === 'mitre_tactics') {
    return getMitreTactics();
  }
  if (field === 'mitre_techniques') {
    return getMitreTechniques();
  }
  if (field === 'dataset') {
    return getDatasetYamlOptions(continuousBaselines);
  }
  return YAML_FIELD_OPTIONS[field] || null;
}

/**
 * Convert YAML options to CodeMirror completions
 */
function yamlOptionsToCompletions(options: YamlOption[], from: number, field?: string): CompletionResult {
  const completions: Completion[] = options.map((opt, index) => ({
    label: opt.value,
    detail: opt.label !== opt.value ? opt.label : undefined,
    info: opt.description,
    boost: options.length - index, // Maintain order
    type: 'constant',
  }));

  return {
    from,
    options: completions,
    // Schedule values contain */spaces — keep popup open while typing cron
    validFor: field === 'schedule' ? /^[*/\d\s,-]*$/ : /^[\w-]*$/,
  };
}

/**
 * Convert query options to CodeMirror completions
 */
function queryOptionsToCompletions(
  options: QueryOption[],
  range: CompletionRange,
  context: string | null,
): CompletionResult {
  const completions: Completion[] = options.map((opt, index) => {
    const completion: Completion = {
      label: opt.value,
      info: opt.description,
      boost: options.length - index,
    };

    // Set type based on context for proper icons
    switch (context) {
      case 'command':
        completion.type = 'function';
        break;
      case 'field':
        // `#` numeric / `a` everything else, never CodeMirror's `property` square.
        completion.type = fieldCompletionType(opt.dataType);
        // Add category as section if available
        if (opt.category) {
          completion.detail = opt.category;
        }
        break;
      case 'function':
        completion.type = 'function';
        // Add parentheses for function completion
        completion.apply = `${opt.value}()`;
        break;
      case 'parameter':
        completion.type = 'field-param';
        break;
      case 'argument_value':
        // Plain value (span=1h, type=inner): never append `()` (NAN-3193).
        completion.type = 'constant';
        break;
      case 'source_type':
        completion.type = 'enum';
        completion.apply = valueCompletionApply(opt.value, range);
        break;
      case 'table_wildcard':
        completion.type = 'keyword';
        break;
      default:
        completion.type = 'text';
    }

    return completion;
  });

  return {
    from: range.from,
    to: range.to,
    options: completions,
    validFor: completionValidFor(context, range, options.map((o) => o.value)),
  };
}

/**
 * YAML section autocomplete source
 */
function createYamlAutocomplete(continuousBaselines: boolean) {
  return async function yamlAutocomplete(context: CompletionContext): Promise<CompletionResult | null> {
    const doc = context.state.doc.toString();
    const pos = context.pos;

    // Only provide completions in YAML section
    if (!isInYamlSection(doc, pos)) {
      return null;
    }

    // Get the current line
    const line = context.state.doc.lineAt(pos);
    const lineText = line.text;
    const lineStart = line.from;
    const posInLine = pos - lineStart;

    // Check if we're after a colon (completing a field value)
    const colonMatch = lineText.match(/^(\w+):\s*/);
    if (colonMatch) {
      const fieldName = colonMatch[1];
      const colonEnd = colonMatch[0].length;

      // Only trigger if cursor is after the colon+space
      if (posInLine >= colonEnd) {
        const options = getYamlFieldOptions(fieldName, continuousBaselines);
        if (options) {
          // Calculate from position (start of value)
          const from = lineStart + colonEnd;
          return yamlOptionsToCompletions(options, from, fieldName);
        }
      }
    }

    return null;
  };
}

/**
 * Query section autocomplete source
 */
export async function queryAutocomplete(context: CompletionContext): Promise<CompletionResult | null> {
  const doc = context.state.doc.toString();
  const pos = context.pos;

  // Only provide completions in query section
  if (isInYamlSection(doc, pos)) {
    return null;
  }

  // Get suggestions from existing utility
  const result = await getQueryAutocompleteSuggestions(doc, pos, []);

  // Same replacement span as the search bar: whole dotted field names, whole
  // nPL value tokens (hyphens, dots, colons…) for values (NAN-5500).
  const range = completionRange(doc, pos, result.context);
  const options = valueOptionsAfterTyping(result.options, doc, range, result.context, context.explicit);
  if (options.length === 0) {
    return null;
  }

  return queryOptionsToCompletions(options, range, result.context);
}

/**
 * YAML field name completions (for typing new fields)
 */
export function getYamlFieldSnippets(continuousBaselines = false): Completion[] {
  const datasetSnippet = continuousBaselines
    ? snippetCompletion('dataset: ${1|logs,spans,metrics,risk,deviations|}', {
        label: 'dataset',
        info: 'Dataset the rule queries (non-logs are scheduled-only)',
      })
    : snippetCompletion('dataset: ${1|logs,spans,metrics,risk|}', {
        label: 'dataset',
        info: 'Dataset the rule queries (non-logs are scheduled-only)',
      });
  return [
    snippetCompletion('title: ${name}', { label: 'title', info: 'Rule name (snake_case)' }),
    snippetCompletion('description: ${description}', { label: 'description', info: 'Rule description' }),
    snippetCompletion('author: ${author}', { label: 'author', info: 'Rule author' }),
    snippetCompletion('severity: ${1|critical,high,medium,low,informational|}', { label: 'severity', info: 'Alert severity' }),
    snippetCompletion('mode: ${1|staging,live,alerting,paused|}', { label: 'mode', info: 'Rule mode' }),
    snippetCompletion('detection_mode: ${1|realtime,scheduled|}', { label: 'detection_mode', info: 'Detection mode' }),
    datasetSnippet,
    ...(continuousBaselines
      ? [
          snippetCompletion('baseline_version: ${1:1}', {
            label: 'baseline_version',
            info: 'Pinned baseline semantics version for dataset: deviations rules',
          }),
        ]
      : []),
    snippetCompletion('alert_mode: ${1|grouped,per_event|}', { label: 'alert_mode', info: 'Alert mode (grouped or per_event)' }),
    snippetCompletion('schedule: ${1|*/1 * * * *,*/30 * * * * *,*/5 * * * *,*/15 * * * *,0 * * * *|}', { label: 'schedule', info: 'Cron schedule (select or type custom)' }),
    snippetCompletion('lookback: ${1|15m,1h,6h,24h,7d|}', { label: 'lookback', info: 'Lookback window' }),
    snippetCompletion('tags: ${tags}', { label: 'tags', info: 'Comma-separated tags' }),
    snippetCompletion('narrative: ${narrative}', { label: 'narrative', info: 'Detection narrative' }),
    snippetCompletion('mitre_tactics: ${tactics}', { label: 'mitre_tactics', info: 'MITRE ATT&CK tactics' }),
    snippetCompletion('mitre_techniques: ${techniques}', { label: 'mitre_techniques', info: 'MITRE ATT&CK techniques' }),
    snippetCompletion('risk_score: ${1|auto,90,75,50,25|}', { label: 'risk_score', info: 'Risk score' }),
  ];
}

function riskEntitySnippet(profile: SchemaProfileId | null): Completion {
  const choices = riskEntityOptions(profile)
    .slice(0, 4)
    .map((o) => o.value)
    .join(',');
  return snippetCompletion(`risk_entity: \${1|${choices}|}`, { label: 'risk_entity', info: 'Risk entity field' });
}

/**
 * YAML field name autocomplete for new lines
 */
function createYamlFieldAutocomplete(continuousBaselines: boolean) {
  return async function yamlFieldAutocomplete(context: CompletionContext): Promise<CompletionResult | null> {
    const doc = context.state.doc.toString();
    const pos = context.pos;

    // Only in YAML section
    if (!isInYamlSection(doc, pos)) {
      return null;
    }

    // Check if we're at the start of a line (possibly with partial field name)
    const line = context.state.doc.lineAt(pos);
    const lineText = line.text.substring(0, pos - line.from);

    // Only if typing a potential field name (start of line, maybe with partial word)
    if (/^\w*$/.test(lineText)) {
      return {
        from: line.from,
        options: [...getYamlFieldSnippets(continuousBaselines), riskEntitySnippet(activeSchemaProfile)],
        validFor: /^\w*$/,
      };
    }

    return null;
  };
}

/**
 * Combined autocomplete extension
 */
export function detectionAutocomplete(options: DetectionAutocompleteOptions = {}): Extension {
  primeSchemaProfile();
  const continuousBaselines = Boolean(options.continuousBaselines);
  return autocompletion({
    override: [
      createYamlAutocomplete(continuousBaselines),
      queryAutocomplete,
      createYamlFieldAutocomplete(continuousBaselines),
    ],
    activateOnTyping: true,
    maxRenderedOptions: 50,
    defaultKeymap: true,
    icons: true,
  });
}

export default detectionAutocomplete;

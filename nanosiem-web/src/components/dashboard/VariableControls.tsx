// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * VariableControls Component
 *
 * Renders input controls for dashboard variables in the dashboard toolbar.
 * Supports dropdown (static options), text input, and query-based (dynamic) variables.
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Button } from '@/components/ui/button';
import { RotateCw, Search } from 'lucide-react';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api, type DashboardVariable, type TimeRange } from '@/lib/api';
import { extractReferencedVariables, substituteVariables } from './variable-substitution';

export interface VariableControlsProps {
  variables: DashboardVariable[];
  values: Record<string, string>;
  onChange: (values: Record<string, string>) => void;
  timeRange: TimeRange;
  /**
   * Whether the dashboard has already executed at least once.
   * Query-backed variable options ALWAYS load on mount so dropdowns are
   * populated before the analyst clicks Run; `!hasRunOnce` is only used to
   * commit pending text edits on blur so clicking Run immediately uses them.
   */
  hasRunOnce?: boolean;
}

// DSH22: Radix Select can't represent "no selection", so an explicit sentinel
// option maps back to the empty value (which the substitution module treats as
// "unfiltered"). Radix also forbids an empty-string item value, hence a token.
const ANY_OPTION = '__any__';

function sanitizeSelectOptions(raw: Iterable<unknown>): string[] {
  const deduped = new Set<string>();
  for (const item of raw) {
    if (typeof item === 'string' && item.trim().length > 0 && item !== ANY_OPTION) {
      deduped.add(item);
    }
  }
  return Array.from(deduped);
}

function buildEffectiveValues(
  variables: DashboardVariable[],
  values: Record<string, string>,
): Record<string, string> {
  const effective: Record<string, string> = { ...values };
  for (const variable of variables) {
    if (effective[variable.name] === undefined) {
      effective[variable.name] = variable.defaultValue ?? '';
    }
  }
  return effective;
}

function computeQueryFetchKey(
  variable: DashboardVariable,
  definedSet: Set<string>,
  timeRange: TimeRange,
  effectiveValues: Record<string, string>,
): string {
  const upstreamNames = extractReferencedVariables(variable.query ?? '', definedSet).filter(
    name => name !== variable.name,
  );
  const upstreamSnapshot = upstreamNames
    .map(name => `${name}=${effectiveValues[name] ?? ''}`)
    .join('\0');
  return `${variable.query ?? ''}\0${variable.queryField ?? ''}\0${timeRange.start}\0${timeRange.end}\0${upstreamSnapshot}`;
}

interface QueryOptionsCache {
  [variableName: string]: {
    options: string[];
    loading: boolean;
    error?: string;
  };
}

export function VariableControls({
  variables,
  values,
  onChange,
  timeRange,
  hasRunOnce = true,
}: VariableControlsProps) {
  const [queryCache, setQueryCache] = useState<QueryOptionsCache>({});
  // Local state for text inputs ONLY - never holds dropdown/query keys so
  // applying text edits cannot clobber concurrent dropdown updates.
  const [textValues, setTextValues] = useState<Record<string, string>>({});
  // Track if any text value has pending changes
  const [hasPendingChanges, setHasPendingChanges] = useState(false);
  // DSH55: names of text variables with un-applied edits, so an external
  // `values` change (dropdown pick) doesn't wipe pending typing.
  const pendingKeys = useRef<Set<string>>(new Set());
  // DSH54: per-variable request sequence so a stale (slower / older time-range /
  // older sibling-value) option response can't overwrite a newer one.
  const fetchSeq = useRef<Record<string, number>>({});
  // NAN-6252: per-variable dependency fingerprint so a query variable only
  // re-fetches when its query/field, timeRange, or an UPSTREAM referenced
  // variable changes — never on unrelated panel loads or edits to its own value.
  const lastFetchKey = useRef<Record<string, string>>({});

  // Sync textValues with external values for text variables ONLY, preserving
  // keys the user is mid-edit on (DSH55).
  useEffect(() => {
    setTextValues(prev => {
      const next: Record<string, string> = {};
      for (const variable of variables) {
        if (variable.type !== 'text') continue;
        if (pendingKeys.current.has(variable.name) && variable.name in prev) {
          next[variable.name] = prev[variable.name];
        } else {
          next[variable.name] = values[variable.name] ?? '';
        }
      }
      return next;
    });
    setHasPendingChanges(pendingKeys.current.size > 0);
  }, [values, variables]);

  // Fetch options for a single query-type variable with explicit inputs so
  // unrelated re-renders never destabilize the callback identity.
  const fetchQueryOptions = useCallback(async (
    variable: DashboardVariable,
    targetTimeRange: TimeRange,
    effectiveValues: Record<string, string>,
    definedNames: string[],
  ) => {
    if (!variable.query || !variable.queryField) return;
    const queryField = variable.queryField;

    const seq = (fetchSeq.current[variable.name] ?? 0) + 1;
    fetchSeq.current[variable.name] = seq;
    const isStale = () => fetchSeq.current[variable.name] !== seq;

    setQueryCache(prev => ({
      ...prev,
      [variable.name]: { options: prev[variable.name]?.options ?? [], loading: true },
    }));

    try {
      // DSH54: pass sibling variable effective values (including defaults) into
      // the option query so CHAINED variables filter immediately without a
      // double-fetch, while blanking the variable's OWN value so it can never
      // self-filter its own option list.
      const optionValues = { ...effectiveValues, [variable.name]: '' };
      const optionQuery = substituteVariables(variable.query, optionValues, definedNames, 'piped');

      const response = await api.panelQuery({
        query: optionQuery,
        query_mode: 'piped',
        time_range: targetTimeRange,
      });
      if (isStale()) return; // a newer fetch superseded this one (DSH54)

      // Extract unique, non-empty values from the specified field.
      // P0-3: ClickHouse/OCSF non-Nullable string columns emit "" for unset
      // fields; passing "" into Radix <SelectItem value=""> throws a hard
      // runtime crash and breaks the entire dashboard page.
      const rawOptions: string[] = [];
      for (const row of response.results) {
        const value = row[queryField];
        if (value !== undefined && value !== null) {
          rawOptions.push(String(value));
        }
      }
      const options = sanitizeSelectOptions(rawOptions).sort();

      // NAN-710: if 0 options came back from a non-empty result set AND the
      // requested field is actually missing from the response shape, surface a
      // diagnostic.
      if (options.length === 0 && response.results.length > 0) {
        const availableFields = Object.keys(response.results[0] ?? {}).sort();
        if (!availableFields.includes(queryField)) {
          if (isStale()) return;
          setQueryCache(prev => ({
            ...prev,
            [variable.name]: {
              options: [],
              loading: false,
              error: `field "${queryField}" not found — available: ${availableFields.join(', ')}`,
            },
          }));
          return;
        }
        // Field is present but every value was null/undefined/empty — genuinely empty.
      }

      if (isStale()) return;
      setQueryCache(prev => ({
        ...prev,
        [variable.name]: {
          options,
          loading: false,
        },
      }));
    } catch (err) {
      if (isStale()) return;
      // Fable R2 P3-2: keep `lastFetchKey` set after an error so unrelated
      // variable edits do NOT auto-re-fire a permanently failing HTTP 400
      // query variable; the analyst recovers explicitly via the Retry button
      // (which calls `fetchQueryOptions` directly).
      setQueryCache(prev => ({
        ...prev,
        [variable.name]: {
          options: [],
          loading: false,
          error: err instanceof Error ? err.message : 'Failed to load options',
        },
      }));
    }
  }, []);

  // Load query-backed variable options immediately on mount (even before the
  // first Run so dropdowns are populated before the analyst clicks Run) and
  // re-fetch ONLY a variable whose query/field, timeRange, or upstream
  // referenced variable actually changed (NAN-6252).
  useEffect(() => {
    const definedNames = variables.map(v => v.name);
    const definedSet = new Set(definedNames);
    const effectiveValues = buildEffectiveValues(variables, values);

    // Drop stale keys for removed variables.
    for (const cachedName of Object.keys(lastFetchKey.current)) {
      if (!definedSet.has(cachedName)) {
        delete lastFetchKey.current[cachedName];
        delete fetchSeq.current[cachedName];
      }
    }

    for (const variable of variables) {
      if (variable.type !== 'query' || !variable.query || !variable.queryField) {
        continue;
      }
      const key = computeQueryFetchKey(variable, definedSet, timeRange, effectiveValues);
      if (lastFetchKey.current[variable.name] === key) {
        continue;
      }
      lastFetchKey.current[variable.name] = key;
      void fetchQueryOptions(variable, timeRange, effectiveValues, definedNames);
    }
  }, [variables, timeRange, values, fetchQueryOptions]);

  const handleRetryQueryVariable = useCallback((variable: DashboardVariable) => {
    const definedNames = variables.map(v => v.name);
    const definedSet = new Set(definedNames);
    const effectiveValues = buildEffectiveValues(variables, values);
    lastFetchKey.current[variable.name] = computeQueryFetchKey(
      variable,
      definedSet,
      timeRange,
      effectiveValues,
    );
    void fetchQueryOptions(variable, timeRange, effectiveValues, definedNames);
  }, [variables, values, timeRange, fetchQueryOptions]);

  // Handler for dropdown/query changes - applies immediately
  const handleChange = (name: string, value: string) => {
    onChange({ ...values, [name]: value });
  };

  // Handler for text input changes - only updates local state
  const handleTextChange = useCallback((name: string, value: string) => {
    pendingKeys.current.add(name);
    setTextValues(prev => ({ ...prev, [name]: value }));
    setHasPendingChanges(true);
  }, []);

  // Apply text input changes - merge ONLY text variable keys onto `values` so
  // concurrent dropdown/query selections are never clobbered.
  const applyTextChanges = useCallback(() => {
    const next: Record<string, string> = { ...values };
    for (const variable of variables) {
      if (variable.type === 'text' && variable.name in textValues) {
        next[variable.name] = textValues[variable.name];
      }
    }
    onChange(next);
    pendingKeys.current.clear();
    setHasPendingChanges(false);
  }, [onChange, values, textValues, variables]);

  // Before the first Run on a `!autoRun` dashboard, commit pending text edits
  // when focus leaves the input so clicking the toolbar "Run" button picks up
  // what the analyst typed without requiring a separate "Apply" click first.
  const handleTextBlur = useCallback(() => {
    if (!hasRunOnce && pendingKeys.current.size > 0) {
      applyTextChanges();
    }
  }, [hasRunOnce, applyTextChanges]);

  // Handle Enter key in text inputs
  const handleKeyDown = useCallback((e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      applyTextChanges();
    }
  }, [applyTextChanges]);

  // Check if there are any text type variables
  const hasTextVariables = variables.some(v => v.type === 'text');

  if (variables.length === 0) {
    return null;
  }

  return (
    <div className="flex items-center gap-3 flex-wrap">
      {variables.map(variable => {
        const staticOptions =
          variable.type === 'dropdown' ? sanitizeSelectOptions(variable.options ?? []) : [];
        const queryOptions =
          variable.type === 'query'
            ? sanitizeSelectOptions(queryCache[variable.name]?.options ?? [])
            : [];
        const rawSelectValue = values[variable.name] ?? variable.defaultValue ?? '';
        const trimmedSelectValue = typeof rawSelectValue === 'string' ? rawSelectValue.trim() : '';
        const dropdownSelectValue =
          trimmedSelectValue === '' || (trimmedSelectValue === '*' && !staticOptions.includes('*'))
            ? ANY_OPTION
            : rawSelectValue;
        const querySelectValue =
          trimmedSelectValue === '' || (trimmedSelectValue === '*' && !queryOptions.includes('*'))
            ? ANY_OPTION
            : rawSelectValue;

        return (
          <div key={variable.name} className="flex items-center gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium whitespace-nowrap">
              {variable.label}
            </Label>

            {variable.type === 'text' && (
              <Input
                value={textValues[variable.name] || ''}
                onChange={e => handleTextChange(variable.name, e.target.value)}
                onBlur={handleTextBlur}
                onKeyDown={handleKeyDown}
                placeholder={variable.defaultValue || 'Any'}
                className="h-8 w-[150px] text-[12px]"
              />
            )}

            {variable.type === 'dropdown' && (
              <Select
                value={dropdownSelectValue}
                onValueChange={value => handleChange(variable.name, value === ANY_OPTION ? '' : value)}
              >
                <SelectTrigger className="h-8 w-[150px] text-[12px]">
                  <SelectValue placeholder="Any" />
                </SelectTrigger>
                <SelectContent>
                  {/* DSH22: explicit clear-to-"any" so a narrowed variable can be
                      widened back to the fleet view without a full reload. */}
                  <SelectItem value={ANY_OPTION} className="text-muted-foreground">
                    Any
                  </SelectItem>
                  {staticOptions.map(option => (
                    <SelectItem key={option} value={option}>
                      {option}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            {variable.type === 'query' && (
              <>
                {queryCache[variable.name]?.loading ? (
                  <div className="h-8 w-[150px] flex items-center justify-center bg-foreground/[0.03] border border-border rounded-md">
                    <LoadingIcon variant="stripes" className="w-[12px] h-[12px] text-muted-foreground" />
                  </div>
                ) : queryCache[variable.name]?.error ? (
                  <div className="inline-flex items-center gap-1.5 min-w-0">
                    <span className="shrink-0 text-[11px] font-medium text-destructive">
                      Load error
                    </span>
                    <span
                      className="font-mono text-[11px] text-destructive truncate max-w-[220px]"
                      title={queryCache[variable.name]?.error}
                    >
                      {queryCache[variable.name]?.error}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRetryQueryVariable(variable)}
                      aria-label={`Retry loading ${variable.label}`}
                      className="shrink-0 h-6 px-1.5 rounded border border-border text-[11px] text-muted-foreground hover:text-foreground hover:bg-foreground/[0.04] inline-flex items-center gap-1"
                    >
                      <RotateCw className="w-[11px] h-[11px]" />
                      Retry
                    </button>
                  </div>
                ) : (
                  <Select
                    value={querySelectValue}
                    onValueChange={value => handleChange(variable.name, value === ANY_OPTION ? '' : value)}
                  >
                    <SelectTrigger className="h-8 w-[150px] text-[12px]">
                      <SelectValue placeholder="Any" />
                    </SelectTrigger>
                    <SelectContent className="max-h-[300px]">
                      {/* DSH22: explicit clear-to-"any" (see dropdown variant). */}
                      <SelectItem value={ANY_OPTION} className="text-muted-foreground">
                        Any
                      </SelectItem>
                      {queryOptions.map(option => (
                        <SelectItem key={option} value={option}>
                          {option}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </>
            )}
          </div>
        );
      })}

      {hasTextVariables && (
        <Button
          size="sm"
          className="h-8"
          onClick={applyTextChanges}
          disabled={!hasPendingChanges}
        >
          <Search className="w-[12px] h-[12px]" />
          Apply
        </Button>
      )}
    </div>
  );
}

export default VariableControls;

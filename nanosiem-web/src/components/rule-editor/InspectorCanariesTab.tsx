// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6444 — Canary Attack Fixtures tab inside the Rule Editor Inspector drawer.
 *
 * Lets analysts attach 1–10 synthetic OCSF 1.10 positive attack JSON fixtures to a
 * detection rule and run deterministic in-memory replay (`POST /api/rules/{id}/canaries/test`)
 * against the live editor query before saving.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Pencil,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { Textarea } from '@/components/ui/textarea';
import { api } from '@/lib/api';
import type { CanaryEventFixture, CanaryReplayItem, CanaryReplaySummary } from '@/lib/api/types';
import { cn } from '@/lib/utils';

export const MAX_CANARY_EVENTS = 10;
export const MAX_CANARY_EVENT_BYTES = 32 * 1024;
export const MAX_CANARY_TOTAL_BYTES = 128 * 1024;
const MAX_CANARY_ID_LEN = 64;
const MAX_CANARY_NAME_LEN = 160;
const MAX_CANARY_DESCRIPTION_LEN = 1024;
const MAX_OCSF_CLASS_UID = 9_999_999;
// Mirrors backend Rust `c.is_control()` (ASCII C0/DEL + Unicode C1 controls).
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

export const DEFAULT_OCSF_CANARY_EVENT: Record<string, unknown> = {
  class_uid: 1007,
  activity_id: 1,
  process: {
    name: 'powershell.exe',
    cmd_line: 'powershell.exe -EncodedCommand SQBFAFgA',
  },
  actor: {
    user: {
      name: 'alice',
    },
  },
  device: {
    hostname: 'wkstn-01',
  },
};

export interface InspectorCanariesTabProps {
  ruleId?: string;
  query: string;
  canaries: CanaryEventFixture[];
  onChange: (next: CanaryEventFixture[]) => void;
  readOnly?: boolean;
  disabled?: boolean;
  /** Injectable test runner for Vitest; defaults to `api.testRuleCanaries`. */
  onTestCanaries?: (args: {
    ruleId: string;
    query: string;
    canaryEvents: CanaryEventFixture[];
  }) => Promise<CanaryReplaySummary>;
}

interface DraftState {
  /** Index being edited, or `null` when creating a new fixture. */
  index: number | null;
  id?: string;
  name: string;
  description: string;
  eventText: string;
}

function utf8ByteLength(value: unknown): number {
  try {
    return new TextEncoder().encode(JSON.stringify(value)).length;
  } catch {
    return Number.POSITIVE_INFINITY;
  }
}

function parseAndValidateDraft(
  draft: DraftState,
  existing: CanaryEventFixture[],
): {
  fixture: CanaryEventFixture | null;
  error: string | null;
  warning: string | null;
} {
  const name = draft.name.trim();
  if (!name) {
    return { fixture: null, error: 'Fixture name is required.', warning: null };
  }
  if (name.length > MAX_CANARY_NAME_LEN) {
    return {
      fixture: null,
      error: `Fixture name cannot exceed ${MAX_CANARY_NAME_LEN} characters.`,
      warning: null,
    };
  }
  if (CONTROL_CHAR_RE.test(name)) {
    return {
      fixture: null,
      error: 'Fixture name cannot contain control characters.',
      warning: null,
    };
  }
  const description = draft.description.trim();
  if (description.length > MAX_CANARY_DESCRIPTION_LEN) {
    return {
      fixture: null,
      error: `Description cannot exceed ${MAX_CANARY_DESCRIPTION_LEN} characters.`,
      warning: null,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(draft.eventText);
  } catch (err) {
    return {
      fixture: null,
      error: `Invalid JSON: ${err instanceof Error ? err.message : 'parse error'}`,
      warning: null,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      fixture: null,
      error: 'Event payload must be a JSON object with OCSF 1.10 fields.',
      warning: null,
    };
  }
  const eventObj = parsed as Record<string, unknown>;
  if (Object.keys(eventObj).length === 0) {
    return {
      fixture: null,
      error: 'Event object cannot be empty.',
      warning: null,
    };
  }

  let warning: string | null = null;
  if ('class_uid' in eventObj) {
    const classUid = eventObj.class_uid;
    if (
      typeof classUid !== 'number' ||
      !Number.isInteger(classUid) ||
      classUid <= 0 ||
      classUid > MAX_OCSF_CLASS_UID
    ) {
      return {
        fixture: null,
        error: 'OCSF class_uid must be a positive integer between 1 and 9,999,999 (e.g. 1007, 3002).',
        warning: null,
      };
    }
  } else {
    warning = 'No OCSF class_uid set — consider adding class_uid (e.g. 1007) for schema fidelity.';
  }

  // NAN-6444 (P1-5): Resolve and attach a unique, length-bounded ID BEFORE
  // measuring per-fixture and total JSON byte sizes so validation matches the
  // exact object persisted to the backend.
  const usedIds = new Set<string>();
  existing.forEach((item, idx) => {
    if (idx === draft.index) return;
    const existingId = item.id?.trim();
    if (existingId) usedIds.add(existingId);
  });

  let resolvedId = draft.id?.trim() ?? '';
  if (resolvedId) {
    if (resolvedId.length > MAX_CANARY_ID_LEN) {
      return {
        fixture: null,
        error: `Fixture ID cannot exceed ${MAX_CANARY_ID_LEN} characters.`,
        warning: null,
      };
    }
    if (CONTROL_CHAR_RE.test(resolvedId)) {
      return {
        fixture: null,
        error: 'Fixture ID cannot contain control characters.',
        warning: null,
      };
    }
    if (usedIds.has(resolvedId)) {
      resolvedId = makeFixtureId(resolvedId, usedIds);
    }
  } else {
    resolvedId = makeFixtureId(name, usedIds);
  }

  const fixture: CanaryEventFixture = {
    id: resolvedId,
    name,
    ...(description ? { description } : {}),
    event: eventObj,
  };

  const singleBytes = utf8ByteLength(fixture);
  if (singleBytes > MAX_CANARY_EVENT_BYTES) {
    return {
      fixture: null,
      error: `Fixture exceeds 32 KiB limit (${Math.ceil(singleBytes / 1024)} KiB).`,
      warning,
    };
  }

  const nextList =
    draft.index === null
      ? [...existing, fixture]
      : existing.map((item, idx) => (idx === draft.index ? fixture : item));

  if (nextList.length > MAX_CANARY_EVENTS) {
    return {
      fixture: null,
      error: `A rule can have at most ${MAX_CANARY_EVENTS} canary fixtures.`,
      warning,
    };
  }

  const totalBytes = utf8ByteLength(nextList);
  if (totalBytes > MAX_CANARY_TOTAL_BYTES) {
    return {
      fixture: null,
      error: `Total canary payload exceeds 128 KiB limit (${Math.ceil(totalBytes / 1024)} KiB).`,
      warning,
    };
  }

  return { fixture, error: null, warning };
}

function makeFixtureId(name: string, usedIds: Set<string>): string {
  const rawSlug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_CANARY_ID_LEN);
  const base = rawSlug || 'canary';
  if (!usedIds.has(base)) {
    return base;
  }
  for (let suffix = 2; suffix < 10_000; suffix += 1) {
    const tag = `-${suffix}`;
    const candidate = `${base.slice(0, MAX_CANARY_ID_LEN - tag.length)}${tag}`;
    if (!usedIds.has(candidate)) {
      return candidate;
    }
  }
  return `canary-${Date.now().toString(36)}`.slice(0, MAX_CANARY_ID_LEN);
}

export function InspectorCanariesTab({
  ruleId,
  query,
  canaries,
  onChange,
  readOnly = false,
  disabled = false,
  onTestCanaries,
}: InspectorCanariesTabProps) {
  const locked = readOnly || disabled;
  const [draft, setDraft] = useState<DraftState | null>(null);
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
  const [testing, setTesting] = useState(false);
  const [testError, setTestError] = useState<string | null>(null);
  const [summary, setSummary] = useState<CanaryReplaySummary | null>(null);
  const [testedFingerprint, setTestedFingerprint] = useState<string | null>(null);
  const runSeqRef = useRef(0);

  const currentFingerprint = useMemo(
    () => `${ruleId ?? ''}\0${query}\0${JSON.stringify(canaries)}`,
    [ruleId, query, canaries],
  );
  const resultsStale = summary !== null && testedFingerprint !== currentFingerprint;

  // Reset editor and replay state when switching to a different rule, and
  // invalidate any in-flight replay response so cross-rule races cannot bleed.
  useEffect(() => {
    runSeqRef.current += 1;
    setDraft(null);
    setExpandedIndex(null);
    setTesting(false);
    setSummary(null);
    setTestedFingerprint(null);
    setTestError(null);
  }, [ruleId]);

  const draftValidation = useMemo(
    () => (draft ? parseAndValidateDraft(draft, canaries) : null),
    [draft, canaries],
  );

  const resultByIndex = useMemo(() => {
    const map = new Map<number, CanaryReplayItem>();
    if (!summary) return map;
    summary.results.forEach((item, idx) => {
      map.set(idx, item);
    });
    return map;
  }, [summary]);

  const startAdd = () => {
    if (locked || canaries.length >= MAX_CANARY_EVENTS) return;
    setDraft({
      index: null,
      name: '',
      description: '',
      eventText: JSON.stringify(DEFAULT_OCSF_CANARY_EVENT, null, 2),
    });
  };

  const startEdit = (index: number) => {
    if (locked) return;
    const target = canaries[index];
    if (!target) return;
    setDraft({
      index,
      id: target.id,
      name: target.name,
      description: target.description ?? '',
      eventText: JSON.stringify(target.event, null, 2),
    });
  };

  const handleSaveDraft = () => {
    if (!draft || !draftValidation?.fixture) return;
    const fixture = draftValidation.fixture;
    const next =
      draft.index === null
        ? [...canaries, fixture]
        : canaries.map((item, idx) => (idx === draft.index ? fixture : item));
    onChange(next);
    setDraft(null);
  };

  const handleDelete = (index: number) => {
    if (locked || draft !== null) return;
    const next = canaries.filter((_, idx) => idx !== index);
    onChange(next);
    setExpandedIndex((prev) => {
      if (prev === null || prev === index) return null;
      return prev > index ? prev - 1 : prev;
    });
  };

  const handleFormatJson = () => {
    if (!draft) return;
    try {
      const parsed = JSON.parse(draft.eventText);
      setDraft({ ...draft, eventText: JSON.stringify(parsed, null, 2) });
    } catch {
      // Inline validation message already reports the parse error.
    }
  };

  const handleRunTest = async () => {
    if (!ruleId || canaries.length === 0 || testing) return;
    const seq = ++runSeqRef.current;
    const snapshotFingerprint = currentFingerprint;
    setTesting(true);
    setTestError(null);
    try {
      const runner =
        onTestCanaries ??
        ((args: { ruleId: string; query: string; canaryEvents: CanaryEventFixture[] }) =>
          api.testRuleCanaries(args.ruleId, {
            query: args.query,
            canaryEvents: args.canaryEvents,
          }));
      const res = await runner({ ruleId, query, canaryEvents: canaries });
      if (runSeqRef.current !== seq) return;
      setSummary(res);
      setTestedFingerprint(snapshotFingerprint);
    } catch (err) {
      if (runSeqRef.current !== seq) return;
      setTestError(err instanceof Error ? err.message : 'Canary test failed.');
    } finally {
      if (runSeqRef.current === seq) {
        setTesting(false);
      }
    }
  };

  const canRunTest = Boolean(ruleId) && canaries.length > 0 && !testing && !disabled;

  return (
    <ScrollArea className="flex-1 min-h-0">
      <div className="p-3 flex flex-col gap-3" data-testid="inspector-canaries-tab">
        {/* Header & actions */}
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <SectionLabel>Canary fixtures</SectionLabel>
              <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
                {canaries.length}/{MAX_CANARY_EVENTS}
              </span>
            </div>
            <p className="mt-0.5 text-[11px] leading-4 text-muted-foreground">
              Positive <Term id="ocsf">OCSF</Term> 1.10 attack events this rule must always match. Blocks regressing tuning proposals.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="default"
            size="xs"
            disabled={!canRunTest}
            onClick={() => void handleRunTest()}
            data-testid="test-canaries-button"
          >
            {testing ? (
              <LoadingIcon className="h-3 w-3" strokeWidth={1.75} />
            ) : (
              <Play className="h-3 w-3" strokeWidth={1.5} />
            )}
            Test Canaries
          </Button>
          {!locked && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={canaries.length >= MAX_CANARY_EVENTS || draft !== null}
              onClick={startAdd}
              data-testid="add-canary-button"
            >
              <Plus className="h-3 w-3" strokeWidth={1.5} />
              Add fixture
            </Button>
          )}
        </div>

        {!ruleId && canaries.length > 0 && (
          <p className="text-[11px] text-muted-foreground" data-testid="canary-unsaved-hint">
            Save this rule to test canaries against the live <Term id="npl">nPL</Term> engine.
          </p>
        )}

        {/* Replay summary banner */}
        {testError && (
          <div
            role="alert"
            data-testid="canary-test-error"
            className="rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-2 text-[11px] text-destructive"
          >
            <span className="font-medium">Canary test failed:</span>{' '}
            <span className="font-mono break-words">{testError}</span>
          </div>
        )}

        {summary && (
          <div
            data-testid="canary-replay-summary"
            data-canary-state={summary.all_passed ? 'passed' : 'failed'}
            className={cn(
              'rounded-md border px-2.5 py-2 text-[11.5px] flex items-center justify-between gap-2',
              summary.all_passed
                ? 'border-success/30 bg-success/10 text-success'
                : 'border-destructive/30 bg-destructive/10 text-destructive',
            )}
          >
            <div className="flex items-center gap-1.5 font-medium tabular-nums min-w-0">
              {summary.all_passed ? (
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              )}
              <span className="truncate">
                {summary.all_passed
                  ? `${summary.passed}/${summary.total} canaries fired`
                  : `Canary regression (${summary.passed}/${summary.total} fired)`}
              </span>
            </div>
            {resultsStale && (
              <span className="text-[10px] font-normal text-muted-foreground shrink-0">
                Stale
              </span>
            )}
          </div>
        )}

        {/* Inline add / edit form */}
        {draft && (
          <div
            data-testid="canary-editor-form"
            className="rounded-md border border-border bg-background/60 p-2.5 flex flex-col gap-2"
          >
            <div className="flex items-center justify-between gap-2">
              <SectionLabel as="h3">
                {draft.index === null ? 'New canary fixture' : 'Edit canary fixture'}
              </SectionLabel>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={handleFormatJson}
              >
                <Code2 className="h-3 w-3" strokeWidth={1.5} />
                Format JSON
              </Button>
            </div>

            <div className="flex flex-col gap-1">
              <SectionLabel as="label" htmlFor="canary-name-input">
                Name
              </SectionLabel>
              <Input
                id="canary-name-input"
                data-testid="canary-name-input"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="Encoded PowerShell cradle"
                maxLength={MAX_CANARY_NAME_LEN}
                className="h-7 text-[11.5px]"
              />
            </div>

            <div className="flex flex-col gap-1">
              <SectionLabel as="label" htmlFor="canary-description-input">
                Description (optional)
              </SectionLabel>
              <Input
                id="canary-description-input"
                data-testid="canary-description-input"
                value={draft.description}
                onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                placeholder="Expected attack telemetry that must always trigger"
                maxLength={MAX_CANARY_DESCRIPTION_LEN}
                className="h-7 text-[11.5px]"
              />
            </div>

            <div className="flex flex-col gap-1">
              <SectionLabel as="label" htmlFor="canary-json-input">
                OCSF 1.10 event JSON
              </SectionLabel>
              <Textarea
                id="canary-json-input"
                data-testid="canary-json-input"
                value={draft.eventText}
                onChange={(e) => setDraft({ ...draft, eventText: e.target.value })}
                spellCheck={false}
                className="min-h-[168px] font-mono text-[11px] leading-relaxed bg-input/40"
              />
            </div>

            {draftValidation?.error && (
              <div
                role="alert"
                data-testid="canary-form-error"
                className="text-[11px] text-destructive"
              >
                {draftValidation.error}
              </div>
            )}
            {!draftValidation?.error && draftValidation?.warning && (
              <div
                data-testid="canary-form-warning"
                className="text-[11px] text-warning"
              >
                {draftValidation.warning}
              </div>
            )}

            <div className="flex items-center justify-end gap-1.5 pt-1">
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setDraft(null)}
                data-testid="canary-cancel-button"
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="default"
                size="xs"
                disabled={!draftValidation?.fixture}
                onClick={handleSaveDraft}
                data-testid="canary-save-button"
              >
                {draft.index === null ? 'Add fixture' : 'Update fixture'}
              </Button>
            </div>
          </div>
        )}

        {/* Empty state */}
        {canaries.length === 0 && !draft && (
          <div
            data-testid="canary-empty-state"
            className="rounded-md border border-dashed border-border px-3 py-5 text-center"
          >
            <ShieldCheck className="h-5 w-5 mx-auto mb-1.5 text-muted-foreground/70" strokeWidth={1.5} />
            <p className="text-[11.5px] font-medium text-foreground">No canary fixtures yet</p>
            <p className="mt-0.5 text-[11px] text-muted-foreground">
              Add known-malicious OCSF 1.10 events so tuning proposals cannot silently blind this rule.
            </p>
          </div>
        )}

        {/* Fixture list */}
        {canaries.length > 0 && (
          <div className="flex flex-col gap-2" data-testid="canary-fixture-list">
            {canaries.map((fixture, index) => {
              const replayItem = !resultsStale ? resultByIndex.get(index) : undefined;
              const isExpanded = expandedIndex === index;
              const missingClassUid =
                typeof fixture.event?.class_uid !== 'number' ||
                !Number.isInteger(fixture.event.class_uid);

              return (
                <div
                  key={fixture.id ?? `${fixture.name}-${index}`}
                  data-testid={`canary-fixture-item-${index}`}
                  className={cn(
                    'rounded-md border bg-background/50 p-2.5 flex flex-col gap-1.5',
                    replayItem && !replayItem.fired
                      ? 'border-destructive/40'
                      : 'border-border',
                  )}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="text-[12px] font-medium text-foreground truncate">
                          {fixture.name}
                        </span>
                        {replayItem && (
                          <StatusText
                            tone={replayItem.fired ? 'success' : 'danger'}
                            className="shrink-0 text-[10.5px]"
                            data-testid={`canary-result-status-${index}`}
                          >
                            {replayItem.fired ? (
                              <span className="inline-flex items-center gap-0.5">
                                <CheckCircle2 className="h-3 w-3" strokeWidth={1.5} />
                                Fired
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-0.5">
                                <XCircle className="h-3 w-3" strokeWidth={1.5} />
                                Missed
                              </span>
                            )}
                          </StatusText>
                        )}
                      </div>
                      {fixture.description && (
                        <p className="mt-0.5 text-[11px] text-muted-foreground leading-4">
                          {fixture.description}
                        </p>
                      )}
                      {replayItem && !replayItem.fired && replayItem.reason && (
                        <p
                          data-testid={`canary-result-reason-${index}`}
                          className="mt-1 text-[10.5px] text-destructive leading-4"
                        >
                          {replayItem.reason}
                        </p>
                      )}
                      {missingClassUid && (
                        <p className="mt-0.5 text-[10px] text-warning">
                          Missing OCSF class_uid
                        </p>
                      )}
                    </div>

                    <div className="flex items-center gap-0.5 shrink-0">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label={isExpanded ? `Collapse JSON for ${fixture.name}` : `Inspect JSON for ${fixture.name}`}
                        onClick={() => setExpandedIndex(isExpanded ? null : index)}
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                        )}
                      </Button>
                      {!locked && (
                        <>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`Edit ${fixture.name}`}
                            disabled={draft !== null}
                            onClick={() => startEdit(index)}
                            data-testid={`edit-canary-button-${index}`}
                          >
                            <Pencil className="h-3 w-3 text-muted-foreground" strokeWidth={1.5} />
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`Delete ${fixture.name}`}
                            disabled={draft !== null}
                            onClick={() => handleDelete(index)}
                            data-testid={`delete-canary-button-${index}`}
                          >
                            <Trash2 className="h-3 w-3 text-muted-foreground" strokeWidth={1.5} />
                          </Button>
                        </>
                      )}
                    </div>
                  </div>

                  {isExpanded && (
                    <pre className="mt-1 max-h-48 overflow-auto rounded border border-border/70 bg-muted/30 p-2 font-mono text-[10.5px] leading-relaxed text-foreground/90 whitespace-pre-wrap break-all">
                      {JSON.stringify(fixture.event, null, 2)}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </ScrollArea>
  );
}

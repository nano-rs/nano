// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * ParserTestLab — Right-side panel for testing parsers.
 *
 * Structured test results with:
 * - Card-style event rows with colored left border (green/red)
 * - Key field preview in collapsed state + field count badge
 * - Two-column grid layout for parsed fields when expanded
 * - Paste box pinned at the bottom for custom log input
 */

import { useState } from 'react';
import { VrlErrorText } from './VrlErrorText';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import {
  Play,
  Database,
  FlaskConical,
  Clipboard,
  CircleCheck,
  XCircle,
  ChevronRight,
  ChevronDown,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useTestLogSourceVrl, useTestLogSourceVrlLive } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { runParserTests } from '@/lib/parser-test-pool';
import { useToast } from '@/hooks/use-toast';
import { extractFields } from './TestResultRow';
import type { LiveTestResult, OcsfValidationResult } from '@/lib/api/types';
import { OcsfValidationErrors } from '@/components/log-sources/OcsfGate';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { readSchemaFieldEntry, type SemanticField } from '@/lib/schema-fields';
import { Term } from '@/components/ui/term';

interface ParserTestLabProps {
  vrlCode: string;
  sourceType: string;
  currentDeployedVrl?: string;
  /**
   * NAN-874: when present, the paste test runs `vrlCode → extensionVrl` as a chain
   * (matches the production extension pipeline). Live test is hidden in this mode
   * pending chain-aware comparison support on the backend.
   */
  extensionVrl?: string;
  /**
   * NAN-5079: the source under test. A passing OCSF test of its STORED parser
   * generation becomes the source's OCSF receipt (the server ignores an
   * unsaved buffer).
   */
  logSourceId?: string;
}

/** Key fields to preview in collapsed row — shown as badges */
// NAN-4903: named as concepts and read through the profile-aware field map, so
// an OCSF parser's `src_endpoint.ip` previews like a UDM parser's `src_ip`.
const PREVIEW_FIELDS: readonly SemanticField[] = ['eventType', 'srcIp', 'destHost', 'destIp', 'user', 'processName', 'httpMethod', 'srcHost'];

/** Render parsed fields — diffs grouped at top, unchanged in grid below */
function FieldGrid({
  newFields,
  currentFields,
}: {
  newFields: Record<string, string>;
  currentFields?: Record<string, string>;
}) {
  const allKeys = [...new Set([
    ...Object.keys(newFields),
    ...(currentFields ? Object.keys(currentFields) : []),
  ])].sort();

  if (allKeys.length === 0) {
    return <p className="text-[11px] text-muted-foreground p-3">No fields extracted</p>;
  }

  // Separate changed vs unchanged fields
  const changed: string[] = [];
  const unchanged: string[] = [];
  for (const key of allKeys) {
    const curr = currentFields?.[key];
    const next = newFields[key];
    if (currentFields && ((!curr && next) || (curr && !next) || (curr && next && curr !== next))) {
      changed.push(key);
    } else {
      unchanged.push(key);
    }
  }

  // Unmapped / legacy-ext keys are grouped below the mapped fields.
  const isExtra = (k: string) => k.startsWith('unmapped.') || k.startsWith('ext.');
  const udmUnchanged = unchanged.filter(k => !isExtra(k));
  const extUnchanged = unchanged.filter(isExtra);

  const renderFieldRow = (key: string) => {
    const curr = currentFields?.[key];
    const next = newFields[key];
    const isNew = !curr && next;
    const isRemoved = curr && !next;
    const isChanged = curr && next && curr !== next;

    let valueBg = '';
    let valueColor = 'text-foreground';
    if (isNew) { valueBg = 'bg-green-500/10'; valueColor = 'text-green-700 dark:text-green-400'; }
    else if (isRemoved) { valueBg = 'bg-red-500/10'; valueColor = 'text-red-600 dark:text-red-400'; }
    else if (isChanged) { valueBg = 'bg-yellow-500/10'; valueColor = 'text-amber-700 dark:text-yellow-400'; }

    return (
      <div key={key} className={`flex items-baseline gap-2 px-3 py-1 rounded ${valueBg}`}>
        <span className="text-muted-foreground text-[11px] font-mono shrink-0 w-[180px] break-all" title={key}>
          {key}
        </span>
        <span className={`text-[11px] font-mono ${valueColor} min-w-0 break-all whitespace-pre-wrap`} title={next || curr || ''}>
          {isRemoved ? (
            <span className="line-through">{curr}</span>
          ) : (
            next || <span className="text-muted-foreground/30">—</span>
          )}
          {isChanged && (
            <span className="text-muted-foreground/50 ml-1 text-[10px]">was: {curr}</span>
          )}
        </span>
      </div>
    );
  };

  return (
    <div className="py-1">
      {/* Diff section — full width, grouped at top */}
      {changed.length > 0 && (
        <div className="mb-1">
          {changed.map(renderFieldRow)}
        </div>
      )}

      {/* Unchanged UDM fields — two-column grid */}
      {udmUnchanged.length > 0 && (
        <>
          {changed.length > 0 && (
            <div className="border-t border-border/20 mx-3 my-1" />
          )}
          <div>
            {udmUnchanged.map(renderFieldRow)}
          </div>
        </>
      )}

      {/* Unchanged ext fields */}
      {extUnchanged.length > 0 && (
        <>
          <div className="px-3 pt-2 pb-1">
            <span className="text-[10px] uppercase tracking-wider text-muted-foreground/60 font-medium"><Term id="unmapped-field">Unmapped Fields</Term></span>
          </div>
          <div>
            {extUnchanged.map(renderFieldRow)}
          </div>
        </>
      )}
    </div>
  );
}

/** Collapsed event row — shows key field badges + field count */
function EventRowHeader({
  result,
  fields,
  fieldCount,
  expanded,
  onToggle,
}: {
  result: { success: boolean; error?: string };
  fields: Record<string, string>;
  fieldCount: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  const { profile } = useSchemaFieldMap();
  const previewEntries = PREVIEW_FIELDS
    .map(k => readSchemaFieldEntry(fields, k, profile))
    .filter((e): e is { key: string; value: unknown } => e !== null)
    .slice(0, 4)
    .map(e => ({ key: e.key, value: String(e.value) }));

  return (
    <button
      className="w-full flex items-center gap-2 px-3 py-2 text-left hover:bg-muted/20 transition-colors"
      onClick={onToggle}
    >
      {result.success ? (
        <CircleCheck className="w-3.5 h-3.5 text-green-700 dark:text-green-400 shrink-0" />
      ) : (
        <XCircle className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0" />
      )}

      <div className="flex items-center gap-1.5 flex-1 min-w-0 overflow-hidden">
        {previewEntries.map(({ key, value }) => (
          <span
            key={key}
            className="inline-flex items-center gap-1 text-[10px] bg-muted/50 rounded px-1.5 py-0.5 font-mono truncate max-w-[120px]"
            title={`${key}: ${value}`}
          >
            <span className="text-muted-foreground">{key}:</span>
            <span className="text-foreground truncate">{value}</span>
          </span>
        ))}
        {previewEntries.length === 0 && result.error && (
          <span className="text-red-600 dark:text-red-400 text-[10px] truncate" title={result.error}>
            {result.error}
          </span>
        )}
      </div>

      <Badge variant="secondary" className="text-[10px] px-1.5 py-0 rounded shrink-0 font-mono">
        {fieldCount}
      </Badge>

      {expanded ? (
        <ChevronDown className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
      ) : (
        <ChevronRight className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
      )}
    </button>
  );
}

/** One pasted line's parser-test outcome. */
interface PasteResult {
  input: string;
  success: boolean;
  output?: Record<string, unknown>;
  error?: string;
  schemaValidation?: OcsfValidationResult;
}

export function ParserTestLab({ vrlCode, sourceType, currentDeployedVrl, extensionVrl, logSourceId }: ParserTestLabProps) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const canSearch = hasPermission('search:execute');
  const { mutate: testVrl, loading: testLoading } = useTestLogSourceVrl();
  const { mutate: testVrlLive, loading: liveLoading } = useTestLogSourceVrlLive();

  // Paste test state — each non-blank line is tested as a separate event.
  const [pasteInput, setPasteInput] = useState('');
  const [pasteResults, setPasteResults] = useState<PasteResult[] | null>(null);
  const [autoNormalize, setAutoNormalize] = useState(false);

  // Live events state
  const [liveResults, setLiveResults] = useState<LiveTestResult[] | null>(null);
  const [expandedResult, setExpandedResult] = useState<number | null>(null);
  const [liveLimit, setLiveLimit] = useState('10');

  const livePassed = liveResults?.filter(r => r.new_parse.success).length ?? 0;
  const liveFailed = liveResults ? liveResults.length - livePassed : 0;

  const handlePasteTest = async () => {
    // Split on newlines — every non-blank line is its own event. Pasting 5
    // log lines runs 5 separate tests, not 1 collapsed test. Cap to keep a
    // runaway paste from fanning out 100+ concurrent backend calls.
    const MAX_PASTE_EVENTS = 20;
    const lines = pasteInput.split('\n').map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length === 0) {
      toast({ title: 'No input', description: 'Paste one or more raw events to test', variant: 'destructive' });
      return;
    }
    const capped = lines.slice(0, MAX_PASTE_EVENTS);
    if (lines.length > MAX_PASTE_EVENTS) {
      toast({
        title: `Capped at ${MAX_PASTE_EVENTS} events`,
        description: `Testing the first ${MAX_PASTE_EVENTS} of ${lines.length} lines.`,
      });
    }
    try {
      // Bounded concurrency with 429 retry: the server admits a bounded number
      // of concurrent parser tests per user and answers 429 + Retry-After.
      const results: PasteResult[] = await runParserTests(capped, async (line) => {
        const r = await testVrl({
          vrlCode,
          sampleLog: line,
          extensionVrl,
          logSourceId,
          ocsfAutoNormalize: autoNormalize,
        });
        return {
          input: line,
          success: r.success,
          output: r.output as Record<string, unknown> | undefined,
          error: r.error ?? undefined,
          schemaValidation: r.schema_validation,
        };
      });
      setPasteResults(results);
    } catch (err) {
      toast({ title: 'Test error', description: err instanceof Error ? err.message : 'Failed to test', variant: 'destructive' });
    }
  };

  const handleLiveTest = async () => {
    if (!canSearch) {
      toast({
        title: 'Permission required',
        description: 'You need search:execute to fetch live ingested events.',
        variant: 'destructive',
      });
      return;
    }
    try {
      const results = await testVrlLive({
        vrlCode,
        sourceType,
        currentVrl: currentDeployedVrl,
        limit: parseInt(liveLimit, 10),
      });
      setLiveResults(results);
      setExpandedResult(0);
      const passed = results.filter(r => r.new_parse.success).length;
      const failed = results.length - passed;
      if (failed === 0) {
        toast({ title: 'All tests passed', description: `${passed} events parsed successfully` });
      } else {
        toast({ title: `${failed} of ${results.length} failed`, variant: 'destructive' });
      }
    } catch (err) {
      toast({ title: 'Live test error', description: err instanceof Error ? err.message : 'Failed', variant: 'destructive' });
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      handlePasteTest();
    }
  };

  const pastePassed = pasteResults?.filter((r) => r.success).length ?? 0;
  const pasteFailed = pasteResults ? pasteResults.length - pastePassed : 0;

  return (
    <div className="bg-card border-0 flex flex-col h-full min-h-0 overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-border shrink-0">
        <div className="flex items-center gap-2">
          <FlaskConical className="w-3.5 h-3.5 text-muted-foreground" />
          <span className="text-[11.5px] font-medium text-foreground"><Term id="test-lab">Test Lab</Term></span>
          {liveResults && (
            <div className="flex items-center gap-1.5 font-mono text-[10.5px] text-muted-foreground">
              <span className="text-green-700 dark:text-green-400">{livePassed}</span>
              <span>/</span>
              <span>{liveResults.length}</span>
              {liveFailed > 0 && (
                <Badge variant="destructive" className="text-[9.5px] rounded-md px-1 py-0 font-mono">
                  {liveFailed}
                </Badge>
              )}
            </div>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={handleLiveTest}
            disabled={!canSearch || liveLoading || !!extensionVrl}
            title={
              !canSearch
                ? 'Requires search:execute permission to fetch live events'
                : extensionVrl
                  ? 'Live test is not supported for parser extensions; use paste mode'
                  : undefined
            }
            className="h-7 text-[11.5px] rounded-md border-border gap-1"
          >
            {liveLoading ? (
              <LoadingIcon className="w-3 h-3" />
            ) : (
              <Database className="w-3 h-3" />
            )}
            {liveLoading ? 'Fetching...' : 'Fetch Events'}
          </Button>
          <Select value={liveLimit} onValueChange={setLiveLimit} disabled={!canSearch || !!extensionVrl}>
            <SelectTrigger className="w-16 h-7 text-[11.5px] rounded-md border-border">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="5">5</SelectItem>
              <SelectItem value="10">10</SelectItem>
              <SelectItem value="20">20</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      {/* Live event results */}
      <ScrollArea className="flex-1 min-h-0">
        <div className="p-3 space-y-3">
          {liveResults ? (
            liveResults.map((result, idx) => {
              const isExpanded = expandedResult === idx;
              const newFields = extractFields(result.new_parse.output);
              const currentFields = result.current_parse ? extractFields(result.current_parse.output) : undefined;
              const fieldCount = Object.keys(newFields).length;

              return (
                <div
                  key={idx}
                  className={`rounded-md border bg-background overflow-hidden ${
                    result.new_parse.success ? 'border-border' : 'border-red-500/30'
                  }`}
                  style={{
                    borderLeftWidth: '3px',
                    borderLeftColor: result.new_parse.success ? 'rgb(74 222 128)' : 'rgb(248 113 113)',
                  }}
                >
                  <EventRowHeader
                    result={result.new_parse}
                    fields={newFields}
                    fieldCount={fieldCount}
                    expanded={isExpanded}
                    onToggle={() => setExpandedResult(isExpanded ? null : idx)}
                  />

                  {isExpanded && (
                    <div className="border-t border-border/40">
                      {/* Raw log preview */}
                      <div className="px-3 py-1.5 bg-muted/20 border-b border-border/20">
                        <p className="text-[10px] text-muted-foreground font-mono leading-relaxed break-all line-clamp-2">
                          {result.input}
                        </p>
                      </div>
                      {result.new_parse.error ? (
                        <VrlErrorText error={result.new_parse.error} />
                      ) : (
                        <FieldGrid newFields={newFields} currentFields={currentFields} />
                      )}
                    </div>
                  )}
                </div>
              );
            })
          ) : !pasteResults ? (
            <div className="text-center py-12 text-[11px] text-muted-foreground/80">
              Click <strong className="text-foreground/80">Fetch Events</strong> to test against real ingested data
            </div>
          ) : null}

          {/* Paste result cards — one per non-blank input line, rendered after the live results */}
          {pasteResults && pasteResults.map((r, idx) => {
            const fields = extractFields(r.output);
            const fieldCount = Object.keys(fields).length;
            return (
              <div
                key={idx}
                className={`rounded-md border bg-background overflow-hidden ${
                  r.success ? 'border-border' : 'border-red-500/30'
                }`}
                style={{
                  borderLeftWidth: '3px',
                  borderLeftColor: r.success ? 'rgb(74 222 128)' : 'rgb(248 113 113)',
                }}
              >
                <div className="flex items-center gap-2 px-3 py-2">
                  {r.success ? (
                    <CircleCheck className="w-3.5 h-3.5 text-green-700 dark:text-green-400 shrink-0" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0" />
                  )}
                  <span className="font-mono text-[10.5px] text-muted-foreground">
                    Event {idx + 1}
                  </span>
                  <Badge variant="secondary" className="text-[9.5px] px-1.5 py-0 rounded font-mono">
                    {fieldCount}
                  </Badge>
                </div>
                <div className="border-t border-border/40">
                  <div className="px-3 py-1.5 bg-muted/20 border-b border-border/20">
                    <p className="text-[10px] text-muted-foreground font-mono leading-relaxed break-all line-clamp-2">
                      {r.input}
                    </p>
                  </div>
                  {r.schemaValidation && !r.schemaValidation.valid ? (
                    <>
                      <OcsfValidationErrors validation={r.schemaValidation} />
                      <FieldGrid newFields={fields} />
                    </>
                  ) : r.error ? (
                    <VrlErrorText error={r.error} />
                  ) : (
                    <FieldGrid newFields={fields} />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </ScrollArea>

      {/* Paste input — pinned at bottom, always editable */}
      <div className="shrink-0 border-t border-border p-3">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
          <div className="flex items-center gap-2">
            <Clipboard className="w-3 h-3 text-muted-foreground" />
            <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              Paste raw logs (one per line)
            </span>
            {pasteResults && pasteResults.length > 0 && (
              <span className="font-mono text-[10px] text-muted-foreground/80" data-testid="parser-test-summary" data-passed={pastePassed} data-total={pasteResults.length}>
                <span className="text-green-700 dark:text-green-400">{pastePassed}</span>
                <span className="text-muted-foreground/60"> / </span>
                <span>{pasteResults.length}</span>
                {pasteFailed > 0 && (
                  <span className="text-red-600 dark:text-red-400"> · {pasteFailed} failed</span>
                )}
              </span>
            )}
          </div>
          <label
            htmlFor="parser-test-auto-normalize"
            className="inline-flex items-center gap-1.5 cursor-pointer select-none font-mono text-[10.5px] text-muted-foreground hover:text-foreground"
            title="Run the automatic Rust OCSF post-pass after VRL: derives enum labels and profiles, casts types, and moves leftover keys into unmapped."
          >
            <input
              id="parser-test-auto-normalize"
              type="checkbox"
              checked={autoNormalize}
              onChange={(e) => setAutoNormalize(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-border accent-primary cursor-pointer"
              data-testid="parser-test-auto-normalize"
            />
            <span>
              Auto <Term id="ocsf">OCSF</Term> normalize
            </span>
          </label>
        </div>
        <div className="flex gap-2 items-start">
          <textarea
            className="flex-1 bg-background font-mono text-[11px] text-foreground p-2 rounded-md border border-border resize-y outline-none placeholder:text-muted-foreground/50 min-h-[100px] max-h-[320px] focus:min-h-[160px] transition-[min-height] duration-150 focus:border-primary focus:ring-1 focus:ring-primary/30"
            placeholder="Paste 1+ raw events, one per line. Cmd/Ctrl+Enter to run."
            value={pasteInput}
            onChange={(e) => setPasteInput(e.target.value)}
            onKeyDown={handleKeyDown}
            spellCheck={false}
          />
          <Button
            size="sm"
            className="h-8 shrink-0 rounded-md px-3 text-[11.5px]"
            onClick={handlePasteTest}
            disabled={testLoading || !pasteInput.trim()}
          >
            {testLoading ? (
              <LoadingIcon className="w-3.5 h-3.5" />
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                <span className="ml-1.5">{pasteResults ? 'Re-test' : 'Test'}</span>
              </>
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

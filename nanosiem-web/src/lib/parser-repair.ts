// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6109: close the loop on pivt parser repair in Add Feed.
 *
 * Before this, a pivt suggestion only showed an "Apply to editor" button.
 * pivt was never told the current errors, a reply without code left the old
 * parser in place with no word, and nothing showed whether the fix worked.
 * This module holds the parts that do not need React: one parser check
 * (VRL validate + every sample test) and a bounded repair loop that feeds the
 * check's errors back to pivt, applies each answer to the wizard's parser,
 * re-checks it, and stops as soon as it passes.
 */
import { api } from '@/lib/api';
import type { MelodEditParserResponse, OcsfValidationResult, VrlDiagnostic } from '@/lib/api';

export interface ParserValidation {
  diagnostics: VrlDiagnostic[];
  syntaxValid: boolean | null;
  errorMessages: string[];
}

export interface ParserSampleTest {
  name: string;
  /** Raw sample input line/event that was tested. */
  input?: string;
  status: 'pass' | 'fail';
  extracted: number;
  error?: string;
  /** Full parsed output object returned by the VRL test endpoint. */
  output?: Record<string, unknown>;
  /** OCSF schema validation verdict when returned by the server. */
  schemaValidation?: OcsfValidationResult;
}

export interface ParserCheck {
  validation: ParserValidation;
  tests: ParserSampleTest[];
}

/** pivt gets this many tries in one repair run (first try plus retries). */
export const MAX_REPAIR_ATTEMPTS = 3;

/** VRL validate, as the Diagnostics pane shows it. */
export async function validateParserVrl(vrl: string): Promise<ParserValidation> {
  if (!vrl.trim()) return { diagnostics: [], syntaxValid: null, errorMessages: ['VRL is empty'] };
  try {
    const result = await api.validateLogSourceVrl(vrl);
    const diagnostics: VrlDiagnostic[] =
      result.diagnostics ?? result.errors.map((message) => ({ severity: 'error' as const, message }));
    return { diagnostics, syntaxValid: result.valid, errorMessages: result.errors };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Validation failed';
    return { diagnostics: [{ severity: 'error', message }], syntaxValid: false, errorMessages: [message] };
  }
}

function isRateLimitedError(err: unknown): boolean {
  const status = (err as { status?: unknown } | null)?.status;
  if (status === 429) return true;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /too many requests|per-user limit|429/i.test(msg);
}

function isBatchEndpointUnsupported(err: unknown): boolean {
  const status = (err as { status?: unknown } | null)?.status;
  return status === 404 || status === 405;
}

const TEST_VRL_BATCH_CHUNK_SIZE = 20;

async function testSamplesSequentially(
  vrl: string,
  samples: string[],
  offset: number,
  options?: { ocsfAutoNormalize?: boolean },
): Promise<ParserSampleTest[]> {
  const results: ParserSampleTest[] = [];
  for (let i = 0; i < samples.length; i++) {
    const sample = samples[i];
    let lastErr: unknown = null;
    let done = false;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const r = await api.testLogSourceVrl(
          vrl,
          sample,
          undefined,
          undefined,
          options?.ocsfAutoNormalize,
        );
        const extracted = r.extracted_field_count ?? (r.output ? Object.keys(r.output).length : 0);
        results.push({
          name: `sample ${offset + i + 1}`,
          input: sample,
          status: r.success ? 'pass' : 'fail',
          extracted,
          error: r.error,
          output: r.output,
          schemaValidation: r.schema_validation,
        });
        done = true;
        break;
      } catch (err) {
        lastErr = err;
        if (attempt === 0 && isRateLimitedError(err)) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          continue;
        }
        break;
      }
    }
    if (!done) {
      results.push({
        name: `sample ${offset + i + 1}`,
        input: sample,
        status: 'fail',
        extracted: 0,
        error: lastErr instanceof Error ? lastErr.message : 'Test failed',
      });
    }
  }
  return results;
}

/** Run the parser on every sample, as the Tests pane shows it.
 *
 * Uses single-compile batch execution (`POST /api/log-sources/test-vrl-batch`,
 * chunked at 20 samples) whenever testing multiple samples so large VRL parsers
 * compile once instead of once per sample. Falls back cleanly to sequential
 * single-sample `testLogSourceVrl` on older servers (HTTP 404/405) or mocks
 * without `testLogSourceVrlBatch`, retrying once on a transient HTTP 429.
 */
export async function testParserVrl(
  vrl: string,
  samples: string[],
  options?: { ocsfAutoNormalize?: boolean },
): Promise<ParserSampleTest[]> {
  if (!vrl.trim() || samples.length === 0) return [];
  if (samples.length === 1 || typeof api.testLogSourceVrlBatch !== 'function') {
    return testSamplesSequentially(vrl, samples, 0, options);
  }

  const results: ParserSampleTest[] = [];
  for (let offset = 0; offset < samples.length; offset += TEST_VRL_BATCH_CHUNK_SIZE) {
    const chunk = samples.slice(offset, offset + TEST_VRL_BATCH_CHUNK_SIZE);
    let lastErr: unknown = null;
    let chunkResults: ParserSampleTest[] | null = null;
    let unsupported = false;

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await api.testLogSourceVrlBatch(
          vrl,
          chunk,
          undefined,
          options?.ocsfAutoNormalize,
        );
        const batchResults = Array.isArray(resp?.results) ? resp.results : [];
        chunkResults = chunk.map((sample, i) => {
          const r = batchResults[i];
          if (!r) {
            return {
              name: `sample ${offset + i + 1}`,
              input: sample,
              status: 'fail' as const,
              extracted: 0,
              error: 'Test failed',
            };
          }
          const extracted = r.extracted_field_count ?? (r.output ? Object.keys(r.output).length : 0);
          return {
            name: `sample ${offset + i + 1}`,
            input: sample,
            status: r.success ? ('pass' as const) : ('fail' as const),
            extracted,
            error: r.error,
            output: r.output,
            schemaValidation: r.schema_validation,
          };
        });
        break;
      } catch (err) {
        lastErr = err;
        if (isBatchEndpointUnsupported(err)) {
          unsupported = true;
          break;
        }
        if (attempt === 0 && isRateLimitedError(err)) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          continue;
        }
        break;
      }
    }

    if (unsupported) {
      const fallback = await testSamplesSequentially(vrl, samples.slice(offset), offset, options);
      results.push(...fallback);
      break;
    }

    if (chunkResults) {
      results.push(...chunkResults);
    } else {
      const errorMsg = lastErr instanceof Error ? lastErr.message : 'Test failed';
      for (let i = 0; i < chunk.length; i++) {
        results.push({
          name: `sample ${offset + i + 1}`,
          input: chunk[i],
          status: 'fail',
          extracted: 0,
          error: errorMsg,
        });
      }
    }
  }
  return results;
}

export async function checkParserVrl(vrl: string, samples: string[]): Promise<ParserCheck> {
  // Run validation before sample tests so they never compete for the single
  // per-principal parser-test worker slot on nanosiem-api.
  const validation = await validateParserVrl(vrl);
  const tests = await testParserVrl(vrl, samples);
  return { validation, tests };
}

/**
 * A parser passes when VRL validate says valid with no error diagnostics and
 * every sample test passes. With samples, at least one test must have run:
 * "no results" is never a pass.
 */
export function parserCheckPasses(check: ParserCheck, sampleCount: number): boolean {
  const { validation, tests } = check;
  if (validation.syntaxValid !== true) return false;
  if (validation.diagnostics.some((d) => d.severity === 'error')) return false;
  if (sampleCount > 0 && tests.length === 0) return false;
  return tests.every((t) => t.status === 'pass');
}

/** The first problems, in plain words: VRL errors first, then failing samples. */
export function parserCheckProblems(check: ParserCheck, limit = 3): string[] {
  const problems: string[] = [];
  for (const d of check.validation.diagnostics) {
    if (d.severity !== 'error') continue;
    const where = d.line != null ? `line ${d.line}${d.col != null ? `:${d.col}` : ''}: ` : '';
    problems.push(`${where}${d.code ? `${d.code} ` : ''}${d.message}`.trim());
  }
  if (problems.length === 0 && check.validation.syntaxValid === false) {
    problems.push(...check.validation.errorMessages.filter((m) => !m.startsWith('Warning:')));
  }
  for (const t of check.tests) {
    if (t.status === 'fail') problems.push(`${t.name} fails: ${t.error || 'the event was dropped'}`);
  }
  return problems.slice(0, limit);
}

const MAX_PROBLEMS_SENT = 12;
const MAX_PROBLEM_CHARS = 600;

/**
 * The repair request. It carries the measured errors, so pivt fixes what the
 * checker sees instead of guessing.
 */
export function buildRepairMessage(check: ParserCheck, opts: { attempt: number; lastReplyHadNoCode?: boolean }): string {
  const problems = parserCheckProblems(check, MAX_PROBLEMS_SENT).map((p) =>
    p.length > MAX_PROBLEM_CHARS ? `${p.slice(0, MAX_PROBLEM_CHARS)}...` : p,
  );
  const lines = [
    'Fix this parser so it compiles and every sample passes.',
    '',
    'These are the current problems from the VRL checker and the sample tests:',
    ...problems.map((p) => `- ${p}`),
    '',
    'Keep the parts that already work. Return the COMPLETE fixed parser in one ```vrl code block, with no line numbers.',
  ];
  if (opts.lastReplyHadNoCode) {
    lines.push('', 'Your last answer had no ```vrl code block, so nothing changed. This time you must include the full parser.');
  }
  if (opts.attempt > 1) {
    lines.push('', `This is try ${opts.attempt} of ${MAX_REPAIR_ATTEMPTS}. The previous fix still failed the checks above.`);
  }
  return lines.join('\n');
}

export type RepairAttemptOutcome = 'passed' | 'failed' | 'no_code' | 'error';

export interface RepairAttempt {
  attempt: number;
  outcome: RepairAttemptOutcome;
  /** First problems after this try (empty when it passed). */
  problems: string[];
  /** pivt's own words for this try. */
  message: string;
}

export interface RepairResult {
  status: 'passed' | 'failed' | 'cancelled';
  attempts: RepairAttempt[];
  /** The parser now in the editor (the latest attempt, or the start when none came back). */
  vrl: string;
  check: ParserCheck;
  /** The model that answered, when the API names it. */
  model?: string;
  /** Set when the AI call itself failed (timeout, quota, not set up). */
  aiError?: string;
}

export type RepairPhase = { attempt: number; phase: 'asking' | 'checking' };

export interface RunParserRepairOptions {
  vrl: string;
  check: ParserCheck;
  sampleCount: number;
  askPivt: (vrl: string, message: string) => Promise<MelodEditParserResponse>;
  checkParser: (vrl: string) => Promise<ParserCheck>;
  /** Write a returned parser into the wizard. Called before it is checked. */
  onApply: (vrl: string) => void;
  onPhase?: (phase: RepairPhase) => void;
  maxAttempts?: number;
  signal?: AbortSignal;
}

/**
 * Ask pivt to fix the parser, apply each answer, re-check it, and feed the
 * new errors back. Stops at the first pass, or after `maxAttempts` tries.
 * It never reports a pass the checker did not measure.
 */
export async function runParserRepair(opts: RunParserRepairOptions): Promise<RepairResult> {
  const maxAttempts = Math.max(1, opts.maxAttempts ?? MAX_REPAIR_ATTEMPTS);
  const attempts: RepairAttempt[] = [];
  let vrl = opts.vrl;
  let check = opts.check;
  let model: string | undefined;
  let lastReplyHadNoCode = false;
  const done = (status: RepairResult['status'], aiError?: string): RepairResult => ({ status, attempts, vrl, check, model, aiError });

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (opts.signal?.aborted) return done('cancelled');
    opts.onPhase?.({ attempt, phase: 'asking' });
    let reply: MelodEditParserResponse;
    try {
      reply = await opts.askPivt(vrl, buildRepairMessage(check, { attempt, lastReplyHadNoCode }));
    } catch (err) {
      if (opts.signal?.aborted) return done('cancelled');
      const message = err instanceof Error ? err.message : 'pivt did not answer';
      attempts.push({ attempt, outcome: 'error', problems: parserCheckProblems(check), message });
      // The AI call failed: retrying the same call rarely helps, and each try
      // can take minutes. Stop and say so.
      return done('failed', message);
    }
    if (opts.signal?.aborted) return done('cancelled');
    model = reply.model?.trim() || model;
    const next = reply.updated_vrl;
    if (!next || !next.trim() || next.trim() === vrl.trim()) {
      lastReplyHadNoCode = true;
      attempts.push({ attempt, outcome: 'no_code', problems: parserCheckProblems(check), message: reply.message ?? '' });
      continue;
    }
    lastReplyHadNoCode = false;
    vrl = next;
    opts.onApply(next);
    opts.onPhase?.({ attempt, phase: 'checking' });
    check = await opts.checkParser(next);
    if (opts.signal?.aborted) return done('cancelled');
    if (parserCheckPasses(check, opts.sampleCount)) {
      attempts.push({ attempt, outcome: 'passed', problems: [], message: reply.message ?? '' });
      return done('passed');
    }
    attempts.push({ attempt, outcome: 'failed', problems: parserCheckProblems(check), message: reply.message ?? '' });
  }
  return done('failed');
}

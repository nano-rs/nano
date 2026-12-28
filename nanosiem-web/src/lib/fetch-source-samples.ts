// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared live & unmatched raw log sample fetcher for Parser Test Lab and
 * OcsfForgePanel (NAN-6204).
 *
 * Guarantees:
 * - Canonical `nplFieldEquals` quoting (never vulnerable to quote/pipe injection)
 * - Exact canonical OCSF unmatched predicate from NAN-6202 when `unmatchedOnly` is true
 * - Explicit `| fields raw_data, message` projection so NanoStore Gear-1 returns
 *   real raw wire logs rather than flattened OCSF columns
 * - `extractRawLogSample` filtering (prefers `raw_data` -> `message`, skips indexed
 *   OCSF rows including `class_uid === 0`, skips empty `{}` / blank rows)
 * - Deduplication + shape-diverse capping via `selectDiverseSamples`
 */

import { parse as parseYaml } from 'yaml';
import { api } from '@/lib/api';
import type { ForgeSynthResponse } from '@/lib/api/parsers-forge';
import { nplFieldEquals } from '@/lib/npl-quote';
import { extractRawLogSample } from '@/lib/raw-log-sample';
import { parseSampleLines, selectDiverseSamples } from '@/components/parser/forge-utils';

/**
 * Maximum stratified live samples requested from `GET /api/parsers/forge/samples`
 * (backend clamps `limit` to `1..=256`; NAN-6237).
 */
export const FORGE_LIVE_SAMPLES_LIMIT = 256;

/**
 * Single-sample UTF-8 byte ceiling matching backend `MAX_FORGE_SAMPLE_BYTES` (128 KiB).
 */
export const MAX_ETCH_SAMPLE_BYTES = 128 * 1024;

/**
 * Cumulative UTF-8 byte ceiling for client-assembled Etch sample batches (1.5 MiB).
 * Leaves 512 KiB of headroom below backend `MAX_FORGE_TOTAL_BYTES` (2 MiB) so
 * server-side additive IR evolution can merge existing golden samples without HTTP 413.
 */
export const MAX_ETCH_TOTAL_BYTES = 1536 * 1024;

const utf8Encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;

/** Compute exact UTF-8 byte length for a raw log string. */
export function utf8ByteLength(value: string): number {
  return utf8Encoder ? utf8Encoder.encode(value).byteLength : value.length;
}

export interface BoundEtchSamplesOptions {
  /** Maximum samples to return (default `FORGE_LIVE_SAMPLES_LIMIT` = 256). */
  maxSamples?: number;
  /** Maximum UTF-8 bytes per individual sample (default `MAX_ETCH_SAMPLE_BYTES` = 128 KiB). */
  maxSampleBytes?: number;
  /** Maximum cumulative UTF-8 bytes across the batch (default `MAX_ETCH_TOTAL_BYTES` = 1.5 MiB). */
  maxTotalBytes?: number;
}

function resolvePositiveIntCap(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 1) {
    return fallback;
  }
  return Math.floor(value);
}

/**
 * Parse raw log samples from an editor textarea while preserving JSON array inputs
 * AND multiline payloads (XML `<Event>...</Event>`, pretty-printed JSON objects, and
 * indented stack traces) without shattering them on bare newlines (`NAN-6237`).
 */
export function parseEtchSampleInput(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed
          .map((item) => (typeof item === 'string' ? item.trim() : JSON.stringify(item)))
          .filter((item) => item.length > 0);
      }
    } catch {
      // Fall through to multiline-safe splitter below.
    }
  }
  return parseSampleLines(text);
}

/**
 * Trim, deduplicate, and bound a raw log sample list to safe count and UTF-8 byte
 * ceilings so `/api/parsers/forge/synth` never rejects the batch with HTTP 413.
 * Preserves input order and skips individual oversized samples instead of breaking early
 * so smaller subsequent shapes still fit.
 */
export function boundEtchSamples(
  samples: ReadonlyArray<string>,
  opts?: BoundEtchSamplesOptions,
): string[] {
  const maxSamples = resolvePositiveIntCap(opts?.maxSamples, FORGE_LIVE_SAMPLES_LIMIT);
  const maxSampleBytes = resolvePositiveIntCap(opts?.maxSampleBytes, MAX_ETCH_SAMPLE_BYTES);
  const maxTotalBytes = resolvePositiveIntCap(opts?.maxTotalBytes, MAX_ETCH_TOTAL_BYTES);

  const seen = new Set<string>();
  const out: string[] = [];
  let totalBytes = 0;

  for (const raw of samples) {
    if (out.length >= maxSamples) break;
    const trimmed = raw.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    const bytes = utf8ByteLength(trimmed);
    if (bytes > maxSampleBytes) continue;
    if (totalBytes + bytes > maxTotalBytes) continue;
    seen.add(trimmed);
    out.push(trimmed);
    totalBytes += bytes;
  }

  return out;
}

export interface MergeEtchSampleBatchesParams extends BoundEtchSamplesOptions {
  /** Highest-priority samples (e.g. visible unmatched/errored Test Lab events). */
  problemSamples: ReadonlyArray<string>;
  /** Loaded matched samples (e.g. visible matched Test Lab events). */
  matchedSamples: ReadonlyArray<string>;
  /** Stratified multi-shape catalog samples from `GET /api/parsers/forge/samples`. */
  stratifiedSamples: ReadonlyArray<string>;
}

/**
 * Union loaded Test Lab samples (problems first, then matched) with stratified multi-shape
 * live catalog samples while strictly enforcing count (`<= 256`) and cumulative UTF-8 byte
 * (`<= 1.5 MiB`) ceilings (`NAN-6237`).
 *
 * Guarantees:
 * - Visible problem/unmatched Test Lab events always appear FIRST so the exact event the
 *   operator is inspecting is never dropped.
 * - Loaded matched events and stratified catalog shapes are both reserved capacity so huge
 *   loaded payloads cannot starve distinct shapes from the catalog (and vice versa).
 * - Deduplicates globally across all inputs and skips samples over `maxSampleBytes` (128 KiB).
 */
export function mergeEtchSampleBatches({
  problemSamples,
  matchedSamples,
  stratifiedSamples,
  maxSamples = FORGE_LIVE_SAMPLES_LIMIT,
  maxSampleBytes = MAX_ETCH_SAMPLE_BYTES,
  maxTotalBytes = MAX_ETCH_TOTAL_BYTES,
}: MergeEtchSampleBatchesParams): string[] {
  const cap = resolvePositiveIntCap(maxSamples, FORGE_LIVE_SAMPLES_LIMIT);
  const singleByteCap = resolvePositiveIntCap(maxSampleBytes, MAX_ETCH_SAMPLE_BYTES);
  const totalByteCap = resolvePositiveIntCap(maxTotalBytes, MAX_ETCH_TOTAL_BYTES);

  const seen = new Set<string>();
  const cleanBucket = (input: ReadonlyArray<string>): Array<{ text: string; bytes: number }> => {
    const out: Array<{ text: string; bytes: number }> = [];
    for (const raw of input) {
      const text = raw.trim();
      if (!text || seen.has(text)) continue;
      const bytes = utf8ByteLength(text);
      if (bytes > singleByteCap) continue;
      seen.add(text);
      out.push({ text, bytes });
    }
    return out;
  };

  let problems = cleanBucket(problemSamples);
  let matched = cleanBucket(matchedSamples);
  const stratified = cleanBucket(stratifiedSamples);

  const hasStratified = stratified.length > 0;
  const hasMatched = matched.length > 0;

  // Diversify very large loaded buckets before applying phase caps so round-0 preserves
  // index 0 while spreading Phase 1/2 slots across distinct shapes rather than duplicates
  // of a single high-volume shape; retain the remaining items in order for Phase 4 spill.
  const diversifyHead = (
    items: Array<{ text: string; bytes: number }>,
    headCap: number,
  ): Array<{ text: string; bytes: number }> => {
    if (headCap <= 0 || items.length <= headCap) return items;
    const headTexts = selectDiverseSamples(
      items.map((item) => item.text),
      headCap,
    );
    const byText = new Map(items.map((item) => [item.text, item]));
    const pickedSet = new Set(headTexts);
    const head = headTexts
      .map((t) => byText.get(t))
      .filter((item): item is { text: string; bytes: number } => item !== undefined);
    const tail = items.filter((item) => !pickedSet.has(item.text));
    return [...head, ...tail];
  };

  const primaryProblemCountCap = hasStratified
    ? Math.max(1, Math.floor(cap / 2))
    : hasMatched
      ? Math.max(1, cap - (cap <= 2 ? 1 : Math.min(matched.length, Math.max(2, Math.floor(cap / 3)))))
      : cap;
  problems = diversifyHead(problems, primaryProblemCountCap);

  const primaryMatchedCountCap = hasStratified
    ? cap >= 3
      ? Math.max(1, Math.floor(cap / 4))
      : 0
    : cap;
  matched = diversifyHead(matched, primaryMatchedCountCap);

  const primaryProblemByteCap = hasStratified
    ? Math.floor(totalByteCap / 2)
    : hasMatched
      ? Math.floor((totalByteCap * 2) / 3)
      : totalByteCap;
  const primaryMatchedByteCap = hasStratified ? Math.floor(totalByteCap / 4) : totalByteCap;

  const out: string[] = [];
  let totalBytes = 0;

  // Phase 1: Loaded problem/unmatched events FIRST (always accept the first fitting sample
  // even if it exceeds the soft half-budget share so index 0 is never starved).
  let problemCount = 0;
  let problemBytes = 0;
  const deferredProblems: Array<{ text: string; bytes: number }> = [];
  for (const item of problems) {
    const withinSoftShare =
      out.length === 0 ||
      (problemCount < primaryProblemCountCap && problemBytes + item.bytes <= primaryProblemByteCap);
    if (out.length < cap && withinSoftShare && totalBytes + item.bytes <= totalByteCap) {
      out.push(item.text);
      totalBytes += item.bytes;
      problemCount += 1;
      problemBytes += item.bytes;
    } else {
      deferredProblems.push(item);
    }
  }

  // Phase 2: Loaded matched events (bounded share when stratified shapes exist).
  let matchedCount = 0;
  let matchedBytes = 0;
  const deferredMatched: Array<{ text: string; bytes: number }> = [];
  for (const item of matched) {
    const withinSoftShare =
      matchedCount < primaryMatchedCountCap && matchedBytes + item.bytes <= primaryMatchedByteCap;
    if (out.length < cap && withinSoftShare && totalBytes + item.bytes <= totalByteCap) {
      out.push(item.text);
      totalBytes += item.bytes;
      matchedCount += 1;
      matchedBytes += item.bytes;
    } else {
      deferredMatched.push(item);
    }
  }

  // Phase 3: Stratified live shapes in backend round-robin shape order.
  for (const item of stratified) {
    if (out.length >= cap) break;
    if (totalBytes + item.bytes > totalByteCap) continue;
    out.push(item.text);
    totalBytes += item.bytes;
  }

  // Phase 4: Spill any remaining deferred problems, then deferred matched, into leftover budget.
  for (const item of deferredProblems) {
    if (out.length >= cap) break;
    if (totalBytes + item.bytes > totalByteCap) continue;
    out.push(item.text);
    totalBytes += item.bytes;
  }
  for (const item of deferredMatched) {
    if (out.length >= cap) break;
    if (totalBytes + item.bytes > totalByteCap) continue;
    out.push(item.text);
    totalBytes += item.bytes;
  }

  return out;
}

/**
 * Format an Etch synthesis progress line including total sample and distinct shape counts.
 */
export function formatEtchSampleProgress(sampleCount: number, shapeCount = 0): string {
  const sampleLabel = `${sampleCount} ${sampleCount === 1 ? 'sample' : 'samples'}`;
  if (shapeCount > 0) {
    const shapeLabel = `${shapeCount} ${shapeCount === 1 ? 'event shape' : 'event shapes'}`;
    return `Synthesizing OCSF parser across ${sampleLabel} (${shapeLabel})…`;
  }
  return `Synthesizing OCSF parser across ${sampleLabel}…`;
}

/**
 * Canonical OCSF unmatched/fallback predicate matching backend
 * `NANOSTORE_UNMATCHED_FILTER` (`nanosiem-api/src/handlers/log_sources.rs`, NAN-6202).
 */
export const OCSF_UNMATCHED_PREDICATE =
  '(class_uid=0 OR (unmapped.parse_fallback=* AND unmapped.parse_fallback!=false AND unmapped.parse_fallback!="0"))';

export interface BuildSourceRawSamplesQueryOptions {
  sourceType: string;
  /** Optional additional canonical route slugs for multi-alias log sources. */
  sourceTypes?: ReadonlyArray<string>;
  /** Search field to filter on (defaults to `'metadata.log_source'`). */
  searchField?: string;
  /**
   * When true, appends the canonical OCSF unmatched/fallback predicate.
   * Callers MUST only pass `true` on OCSF deployments.
   */
  unmatchedOnly?: boolean;
}

export interface FetchSourceRawSamplesOptions extends BuildSourceRawSamplesQueryOptions {
  /** Maximum number of deduplicated raw samples to return (default 12). */
  limit?: number;
  /** Lookback window in hours (default 24). */
  hours?: number;
  /** Optional AbortSignal forwarded to `api.search`. */
  signal?: AbortSignal;
}

export interface FetchUnmatchedOrLatestOptions {
  sourceType: string;
  sourceTypes?: ReadonlyArray<string>;
  searchField?: string;
  /** True on OCSF deployments (default); false skips the OCSF unmatched pass. */
  isOcsf?: boolean;
  limit?: number;
  hours?: number;
  signal?: AbortSignal;
}

export interface FetchUnmatchedOrLatestResult {
  samples: string[];
  mode: 'unmatched' | 'latest';
}

/**
 * True when an error represents an aborted fetch / cancelled async job.
 */
export function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { name?: unknown; code?: unknown };
  return rec.name === 'AbortError' || rec.code === 'ABORTED';
}

/**
 * Build the canonical nPL query to fetch raw wire logs for a log source.
 * Returns `''` when no non-empty source slug is provided so callers never issue
 * an unfiltered search across the entire tenant.
 */
export function buildSourceRawSamplesQuery({
  sourceType,
  sourceTypes,
  searchField = 'metadata.log_source',
  unmatchedOnly = false,
}: BuildSourceRawSamplesQueryOptions): string {
  const seen = new Set<string>();
  const slugs: string[] = [];
  for (const candidate of [sourceType, ...(sourceTypes ?? [])]) {
    const trimmed = candidate.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    slugs.push(trimmed);
  }
  if (slugs.length === 0) return '';

  const clauses = slugs.map((slug) => nplFieldEquals(searchField, slug));
  const base = clauses.length > 1 ? `(${clauses.join(' OR ')})` : clauses[0];
  if (unmatchedOnly) {
    return `${base} AND ${OCSF_UNMATCHED_PREDICATE} | fields raw_data, message`;
  }
  return `${base} | fields raw_data, message`;
}

/**
 * Extract, deduplicate, and diversify raw wire log strings from `/api/search` rows.
 */
export function extractUniqueRawSamples(
  rows: ReadonlyArray<unknown>,
  limit = 12,
): string[] {
  const maxSamples = Math.max(1, Math.floor(limit));
  const seen = new Set<string>();
  const unique: string[] = [];

  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const raw = extractRawLogSample(row as Record<string, unknown>);
    if (!raw || seen.has(raw)) continue;
    seen.add(raw);
    unique.push(raw);
  }

  return selectDiverseSamples(unique, maxSamples);
}

/**
 * Fetch up to `limit` unique, shape-diverse raw wire log samples for a source.
 */
export async function fetchSourceRawSamples({
  sourceType,
  sourceTypes,
  searchField = 'metadata.log_source',
  unmatchedOnly = false,
  limit = 12,
  hours = 24,
  signal,
}: FetchSourceRawSamplesOptions): Promise<string[]> {
  const query = buildSourceRawSamplesQuery({
    sourceType,
    sourceTypes,
    searchField,
    unmatchedOnly,
  });
  if (!query) return [];

  const maxSamples = Math.max(1, Math.floor(limit));
  const lookbackHours = Math.max(1, hours);
  const end = new Date();
  const start = new Date(end.getTime() - lookbackHours * 60 * 60 * 1000);
  // Over-fetch slightly so duplicate keepalive events or blank projection rows
  // don't starve the deduplicated/diversified sample budget.
  const searchLimit = Math.min(Math.max(maxSamples * 3, maxSamples), 60);

  const response = await api.search(
    {
      query,
      time_range: { start: start.toISOString(), end: end.toISOString() },
      limit: searchLimit,
      skip_histogram: true,
      skip_field_stats: true,
    },
    signal ? { signal } : undefined,
  );

  return extractUniqueRawSamples(response.results ?? [], maxSamples);
}

/**
 * Fetch unmatched/fallback raw samples first (on OCSF deployments), falling back
 * to latest raw samples when 0 unmatched events exist in the lookback window.
 */
export async function fetchUnmatchedOrLatestSamples({
  sourceType,
  sourceTypes,
  searchField = 'metadata.log_source',
  isOcsf = true,
  limit = 12,
  hours = 24,
  signal,
}: FetchUnmatchedOrLatestOptions): Promise<FetchUnmatchedOrLatestResult> {
  if (isOcsf) {
    const unmatched = await fetchSourceRawSamples({
      sourceType,
      sourceTypes,
      searchField,
      unmatchedOnly: true,
      limit,
      hours,
      signal,
    });
    if (unmatched.length > 0 || signal?.aborted) {
      return { samples: unmatched, mode: 'unmatched' };
    }
  }

  const latest = await fetchSourceRawSamples({
    sourceType,
    sourceTypes,
    searchField,
    unmatchedOnly: false,
    limit,
    hours,
    signal,
  });
  return { samples: latest, mode: 'latest' };
}

/**
 * Combine unmatched/errored samples and already-matched samples into a capped,
 * shape-diverse batch for Etch synthesis (`NAN-6204`).
 *
 * Prioritizes unmatched/errored samples while ALWAYS reserving room for matched
 * samples when both exist so multi-branch parsers preserve existing working
 * branches while adding rules for unmatched event shapes.
 */
export function collectEtchDraftSamples(
  problemSamples: ReadonlyArray<string>,
  matchedSamples: ReadonlyArray<string>,
  maxSamples = 12,
): string[] {
  const cap = Math.max(1, Math.floor(maxSamples));
  const seen = new Set<string>();
  const uniqueProblems: string[] = [];
  const uniqueMatched: string[] = [];

  for (const s of problemSamples) {
    const trimmed = s.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    uniqueProblems.push(trimmed);
  }
  for (const s of matchedSamples) {
    const trimmed = s.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    uniqueMatched.push(trimmed);
  }

  if (uniqueProblems.length === 0) {
    return selectDiverseSamples(uniqueMatched, cap);
  }
  if (uniqueMatched.length === 0) {
    return selectDiverseSamples(uniqueProblems, cap);
  }

  // Reserve up to 1/3 of slots (min 2 when cap >= 3) for matched events so
  // Etch keeps working branches intact while fixing unmatched ones.
  const matchedReserve =
    cap <= 2 ? 1 : Math.min(uniqueMatched.length, Math.max(2, Math.floor(cap / 3)));
  const problemBudget = Math.max(1, cap - matchedReserve);
  const pickedProblems = selectDiverseSamples(uniqueProblems, problemBudget);
  const remaining = Math.max(0, cap - pickedProblems.length);
  const pickedMatched = remaining > 0 ? selectDiverseSamples(uniqueMatched, remaining) : [];

  return [...pickedProblems, ...pickedMatched];
}

/**
 * Format raw samples for the Etch workbench textarea so `parseSampleLines`
 * round-trips every sample cleanly without shattering multiline logs.
 */
export function formatSamplesForTextarea(samples: ReadonlyArray<string>): string {
  const normalized: string[] = [];
  let hasMultiline = false;

  for (const sample of samples) {
    const trimmed = sample.trim();
    if (!trimmed) continue;
    if (/[\r\n]/.test(trimmed) && trimmed.startsWith('{')) {
      try {
        normalized.push(JSON.stringify(JSON.parse(trimmed)));
        continue;
      } catch {
        // Keep non-JSON multiline raw sample intact below.
      }
    }
    if (/[\r\n]/.test(trimmed)) {
      hasMultiline = true;
    }
    normalized.push(trimmed);
  }

  return normalized.join(hasMultiline ? '\n\n' : '\n');
}

/**
 * Extract the synthesized VRL source from a `ForgeSynthResponse`, falling back
 * to `vrl_code` or parsing `parser_yaml` when `parser_vrl` is absent.
 */
export function extractSynthesizedVrl(
  res: Partial<Pick<ForgeSynthResponse, 'parser_vrl' | 'vrl_code' | 'parser_yaml'>> & {
    vrl?: string | null;
    compiled_vrl?: string | null;
  },
): string | null {
  for (const candidate of [res.parser_vrl, res.vrl_code, res.vrl, res.compiled_vrl]) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate;
    }
  }
  if (typeof res.parser_yaml === 'string' && res.parser_yaml.trim().length > 0) {
    try {
      const parsed: unknown = parseYaml(res.parser_yaml);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        for (const key of ['parser_vrl', 'vrl_code', 'vrl'] as const) {
          const val = obj[key];
          if (typeof val === 'string' && val.trim().length > 0) {
            return val;
          }
        }
        const transform = obj.transform;
        if (transform && typeof transform === 'object' && !Array.isArray(transform)) {
          const tObj = transform as Record<string, unknown>;
          for (const key of ['vrl', 'source'] as const) {
            const val = tObj[key];
            if (typeof val === 'string' && val.trim().length > 0) {
              return val;
            }
          }
        }
      }
    } catch {
      return null;
    }
  }
  return null;
}

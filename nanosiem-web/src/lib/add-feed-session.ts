// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6112: what the Add Feed wizard saves so a user can pick up where they
 * left off, and how a saved copy is read back.
 *
 * The snapshot is plain wizard state. It never holds a token or any other
 * secret: tokens live only in the Connect panel (shown once, never stored),
 * and the server strips secret-looking keys as a second guard. Not saved on
 * purpose:
 *   - a running pivt repair or AI draft job (NAN-6109: never auto-resumed);
 *   - the "publish with warnings" acknowledgement (asked again);
 *   - check results (re-run on load from the parser and samples).
 */

import type { AddFeedSession, AddFeedStage } from '@/lib/api/add-feed-sessions';
import { enclaveStorageKey } from '@/lib/enclave-isolation';

export const SNAPSHOT_VERSION = 1;
/** Samples kept in a save. Bigger pastes keep only the first part. */
export const MAX_SAVED_SAMPLE_CHARS = 256 * 1024;
/** Debounce while typing. */
export const AUTOSAVE_DEBOUNCE_MS = 1500;
/** URL param naming the saved session this page is working on. */
/** Add Feed URL param: a guessed step, used only when nothing is saved (NAN-6118). */
export const STAGE_HINT_PARAM = 'stage_hint';

export const SESSION_PARAM = 'session';

export type EntryPath = 'paste' | 'existing' | 'manual';

export interface AddFeedSnapshot {
  v: typeof SNAPSHOT_VERSION;
  activeStep: number;
  revealedStep: number;
  catalogType: string;
  feedId: string;
  name: string;
  nameTouched: boolean;
  identifierTouched: boolean;
  extraMatchValues: string[];
  nsPrefix: string;
  nsSuffix: string;
  category: string;
  vendor: string;
  product: string;
  description: string;
  transport: 'push' | 'pull';
  protocol: string;
  otlpSignal: string;
  sourceConfigId: string;
  entryPath: EntryPath;
  sampleText: string;
  /** True when sampleText was cut to MAX_SAVED_SAMPLE_CHARS. */
  samplesTrimmed: boolean;
  vrl: string;
  timezone: string;
  persistedSourceType: string | null;
  repositoryDeployed: boolean;
  /** The draft log source, once created. */
  draftId: string | null;
  /** pivt was still fixing the parser at this save (the run is not resumed). */
  repairInterrupted: boolean;
  /** The parser from before that repair, so the user can go back to it. */
  beforeRepairVrl: string | null;
}

/** Wizard step number → stage name (matches AddFeed's STEP_STAGE). */
export const STEP_STAGE: Record<number, AddFeedStage> = {
  1: 'source',
  6: 'details',
  5: 'transport',
  2: 'connect',
  3: 'parse',
  4: 'review',
};
export const STAGE_STEP: Record<string, number> = {
  source: 1,
  details: 6,
  transport: 5,
  connect: 2,
  parse: 3,
  review: 4,
};
/** Steps in the order the wizard shows them. */
export const LINEAR_ORDER = [1, 6, 5, 2, 3, 4];

/** Cut samples to the saved size, on a line break when there is one. */
export function trimSamples(text: string): { text: string; trimmed: boolean } {
  if (text.length <= MAX_SAVED_SAMPLE_CHARS) return { text, trimmed: false };
  const cut = text.slice(0, MAX_SAVED_SAMPLE_CHARS);
  const lastBreak = cut.lastIndexOf('\n');
  return { text: lastBreak > 0 ? cut.slice(0, lastBreak) : cut, trimmed: true };
}

/** Nothing worth saving yet: still on the first step with nothing chosen or typed. */
export function snapshotIsEmpty(s: AddFeedSnapshot): boolean {
  return (
    s.activeStep === 1 &&
    s.revealedStep === 0 &&
    s.catalogType === 'custom' &&
    !s.name.trim() &&
    !s.feedId.trim() &&
    !s.draftId
  );
}

/** What the "In progress" list calls this session. */
export function snapshotTitle(s: AddFeedSnapshot): string {
  return (s.name || s.feedId).trim().slice(0, 200);
}

const str = (v: unknown, fallback = ''): string => (typeof v === 'string' ? v : fallback);
const bool = (v: unknown): boolean => v === true;
const STEPS = new Set(LINEAR_ORDER);

/**
 * Read a saved state back. Returns null when it is not a snapshot this build
 * understands. Every field is checked, since a save may come from an older or
 * newer build (another tab, another device).
 */
export function parseSnapshot(raw: unknown): AddFeedSnapshot | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r.v !== SNAPSHOT_VERSION) return null;
  const activeStep = typeof r.activeStep === 'number' && STEPS.has(r.activeStep) ? r.activeStep : 1;
  const revealedStep =
    typeof r.revealedStep === 'number' && r.revealedStep >= 0 && r.revealedStep < LINEAR_ORDER.length
      ? Math.floor(r.revealedStep)
      : 0;
  const entryPath: EntryPath = r.entryPath === 'existing' || r.entryPath === 'manual' ? r.entryPath : 'paste';
  return {
    v: SNAPSHOT_VERSION,
    activeStep,
    revealedStep,
    catalogType: str(r.catalogType, 'custom') || 'custom',
    feedId: str(r.feedId),
    name: str(r.name),
    nameTouched: bool(r.nameTouched),
    identifierTouched: bool(r.identifierTouched),
    extraMatchValues: Array.isArray(r.extraMatchValues) ? r.extraMatchValues.filter((x): x is string => typeof x === 'string') : [],
    nsPrefix: str(r.nsPrefix, 'default') || 'default',
    nsSuffix: str(r.nsSuffix),
    category: str(r.category),
    vendor: str(r.vendor),
    product: str(r.product),
    description: str(r.description),
    transport: r.transport === 'pull' ? 'pull' : 'push',
    protocol: str(r.protocol, 'nano_https') || 'nano_https',
    otlpSignal: str(r.otlpSignal, 'log') || 'log',
    sourceConfigId: str(r.sourceConfigId),
    entryPath,
    sampleText: str(r.sampleText),
    samplesTrimmed: bool(r.samplesTrimmed),
    vrl: str(r.vrl),
    timezone: str(r.timezone, 'UTC') || 'UTC',
    persistedSourceType: typeof r.persistedSourceType === 'string' ? r.persistedSourceType : null,
    repositoryDeployed: bool(r.repositoryDeployed),
    draftId: typeof r.draftId === 'string' && r.draftId ? r.draftId : null,
    repairInterrupted: bool(r.repairInterrupted),
    beforeRepairVrl: typeof r.beforeRepairVrl === 'string' ? r.beforeRepairVrl : null,
  };
}

/**
 * Where a restored session may land. Connect, Parse and Review need the draft
 * source; without one the user goes back to Transport, where Continue creates
 * it (and the NAN-6036 transport rules apply as usual).
 */
export function restorePosition(
  s: Pick<AddFeedSnapshot, 'activeStep' | 'revealedStep'>,
  hasDraft: boolean,
): { activeStep: number; revealedStep: number } {
  const transportRank = LINEAR_ORDER.indexOf(5);
  let rank = LINEAR_ORDER.indexOf(s.activeStep);
  let revealed = Math.max(s.revealedStep, rank);
  if (!hasDraft) {
    rank = Math.min(rank, transportRank);
    revealed = Math.min(revealed, transportRank);
  }
  return { activeStep: LINEAR_ORDER[rank] ?? 1, revealedStep: Math.max(revealed, rank) };
}

/** A session that can still be resumed (its draft, if any, is not published). */
export function isResumable(session: Pick<AddFeedSession, 'log_source_id' | 'log_source_lifecycle_status'>): boolean {
  if (!session.log_source_id) return true;
  return session.log_source_lifecycle_status === 'draft';
}

/** Friendly name of the step, for "You were on …". */
export const STAGE_LABEL: Record<AddFeedStage, string> = {
  source: 'Source',
  details: 'Details',
  transport: 'How data arrives',
  connect: 'Connect',
  parse: 'Sample and parse',
  review: 'Review',
};

/**
 * NAN-6112: where pasted samples are kept. `true`: in the saved session on the
 * server (they follow the user to another device; the server redacts
 * token-shaped text in them and deletes them after 14 days). `false`: in this
 * browser only (localStorage, keyed by session); the server copy never has
 * them. Pending product sign-off: flip this one constant to keep samples
 * local; nothing else changes.
 */
export const SAVE_SAMPLES_ON_SERVER = true;

const LOCAL_SAMPLES_PREFIX = 'add-feed-samples:';

/** The snapshot as sent to the server (samples left out when they stay local). */
export function snapshotForServer(snap: AddFeedSnapshot, sessionId: string, onServer = SAVE_SAMPLES_ON_SERVER): AddFeedSnapshot {
  if (onServer) return snap;
  const scopedKey = enclaveStorageKey(LOCAL_SAMPLES_PREFIX + sessionId);
  try {
    if (snap.sampleText) localStorage.setItem(scopedKey, snap.sampleText);
    else localStorage.removeItem(scopedKey);
  } catch {
    /* storage blocked: samples are simply not kept */
  }
  return { ...snap, sampleText: '', samplesTrimmed: false };
}

/** A restored snapshot with this browser's samples put back (when they stay local). */
export function withLocalSamples(snap: AddFeedSnapshot, sessionId: string, onServer = SAVE_SAMPLES_ON_SERVER): AddFeedSnapshot {
  if (onServer) return snap;
  try {
    return { ...snap, sampleText: localStorage.getItem(enclaveStorageKey(LOCAL_SAMPLES_PREFIX + sessionId)) ?? '' };
  } catch {
    return snap;
  }
}

/** Drop this browser's copy of a session's samples. */
export function forgetLocalSamples(sessionId: string): void {
  try {
    localStorage.removeItem(enclaveStorageKey(LOCAL_SAMPLES_PREFIX + sessionId));
  } catch {
    /* nothing to drop */
  }
}

/** A new session id (random, chosen by the client). */
export function newSessionId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  // Fallback for very old browsers / test shims.
  const hex = Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

import {
  MAX_IDEMPOTENCY_KEY_LEN,
  isValidSha256Hex,
  normalizeSleepPolicy,
  validateSafeR2Key,
} from "./auth.js";
import type {
  ContainerIngestCommitAck,
  ContainerInstanceType,
  EnclaveSleepPolicy,
  R2UploadMode,
  WalAppendRequest,
  WalAppendResult,
  WalDeadLetterListResponse,
  WalBatchAuth,
  WalDeadLetterMetadata,
  WalDeadLetterReplayResponse,
  WalFlushBatchItem,
  WalFlushReport,
  WalStatusSnapshot,
} from "./types.js";

export interface WalBatchRow {
  seq: number;
  batch_id: string;
  endpoint: string;
  content_type: string;
  content_encoding: string;
  source_type: string | null;
  event_count: number;
  payload_b64: string;
  payload_sha256: string;
  byte_len: number;
  created_at_ms: number;
  attempts: number;
  last_error: string | null;
  /** JSON of `WalBatchAuth`; null on rows queued by an older Worker. */
  auth_json: string | null;
}

export interface WalDeadLetterRow {
  id: number;
  seq: number;
  batch_id: string;
  endpoint: string;
  content_type: string;
  content_encoding: string;
  source_type: string | null;
  event_count: number;
  byte_len: number;
  payload_base64: string;
  payload_sha256: string;
  attempts: number;
  error_status: number | null;
  reason: string;
  created_at_ms: number;
  dead_lettered_at_ms: number;
  auth_json: string | null;
}

export interface WalAckedIdRecord {
  batch_id: string;
  payload_sha256: string;
  acked_at_ms: number;
}

export interface WalDeadLetterReplayOptions {
  ids?: number[];
  batchIds?: string[];
  limit?: number;
  nowMs?: number;
}

export interface WalStorageAdapter {
  initSchema(): void;
  getMeta(key: string): string | null;
  setMeta(key: string, value: string): void;
  getBatchById(batchId: string): { seq: number; payload_sha256: string } | null;
  getAckedBatchById(batchId: string): WalAckedIdRecord | null;
  recordAckedBatchIds(records: WalAckedIdRecord[], maxAgeMs: number, nowMs: number): void;
  insertBatch(req: WalAppendRequest, createdAtMs: number): number;
  pendingTotals(): { count: number; bytes: number };
  deadLetterCount(): number;
  listPendingBatches(
    maxBatches: number,
    maxRawBytes: number,
    maxEncodedBytes?: number,
  ): WalBatchRow[];
  deleteBatchesBySeqs(seqs: number[]): number;
  markBatchAttemptFailure(seqs: number[], errMsg: string): void;
  moveBatchesToDeadLetter(
    rows: WalBatchRow[],
    reason: string,
    errorStatus: number | null,
    deadLetteredAtMs: number,
  ): number;
  listDeadLetters(limit?: number): WalDeadLetterRow[];
  replayDeadLetters(opts?: WalDeadLetterReplayOptions): { replayed: number; batchIds: string[] };
  shredAll(): number;
}

export interface ContainerBatchFlusher {
  flushToContainer(
    enclaveId: string,
    slug: string,
    batches: WalFlushBatchItem[],
    instanceType?: ContainerInstanceType,
  ): Promise<{ ack: ContainerIngestCommitAck; wakeLatencyMs?: number }>;
}

export interface AlarmScheduler {
  getAlarm(): Promise<number | null>;
  setAlarm(scheduledTimeMs: number): Promise<void>;
  deleteAlarm(): Promise<void>;
}

/** Max batches included in a single container HTTP flush call. */
export const MAX_BATCHES_PER_FLUSH = 64;
/** Fast-flush cadence (seconds) while the enclave container is actively awake (console open or 8h first-signup window). */
export const AWAKE_WAL_FLUSH_INTERVAL_SECS = 5;
/** Pending batch count that triggers an immediate flush (512 prevents 64s wakes on Hobby trickle). */
export const BATCH_COUNT_FLUSH_TRIGGER = 512;
/**
 * Max raw payload bytes per flush HTTP request (12 MiB raw -> ~16 MiB base64 JSON, safely below
 * nano-spool's 20 MiB request body limit).
 */
export const MAX_FLUSH_RAW_BYTES = 12 * 1024 * 1024;
/** Max estimated base64 + JSON metadata envelope size per flush HTTP request (17 MiB). */
export const MAX_FLUSH_ENCODED_BYTES = 17 * 1024 * 1024;
export const BASE_RETRY_BACKOFF_MS = 1_000;
export const MAX_RETRY_BACKOFF_MS = 60_000;
const MAX_FLUSH_ROUNDS_PER_CALL = 32;
const ACKED_ID_RETENTION_MS = 24 * 60 * 60 * 1000;
const TOKEN_BUCKET_BURST_SECS = 5;

/** Estimates encoded base64 + JSON framing size for one WAL batch inside a flush envelope. */
export function estimateEncodedBatchBytes(byteLen: number): number {
  const safeLen = Number.isFinite(byteLen) && byteLen > 0 ? byteLen : 0;
  return Math.ceil(safeLen / 3) * 4 + 384;
}

/** The token details stored with a batch, or null when the stored text is damaged. */
function parseStoredAuth(json: string): WalBatchAuth | null {
  try {
    const auth = JSON.parse(json) as WalBatchAuth | null;
    return auth?.credential === "app" || auth?.credential === "edge" ? auth : null;
  } catch {
    return null;
  }
}

/** Returns true strictly for permanent single-batch HTTP rejections eligible for isolation/dead-letter. */
export function isPermanentBatchReject(status: number): boolean {
  return status === 400 || status === 409 || status === 413 || status === 422;
}

/**
 * Strictly parses a container commit ack without EVER inventing missing `committed` or `segment_id`
 * receipts (if fields are absent/false, validation rejects the ack as an unverified flush error).
 */
export function parseContainerCommitAck(raw: unknown): ContainerIngestCommitAck {
  if (!raw || typeof raw !== "object") {
    return {
      committed: false,
      segment_id: "",
      r2_key: "",
      sha256: "",
      acked_seqs: [],
    };
  }
  const obj = raw as Partial<ContainerIngestCommitAck> & {
    segments?: Array<{ segment_id?: unknown; object_key?: unknown; sha256?: unknown }>;
  };
  const firstSeg = Array.isArray(obj.segments) && obj.segments.length > 0 ? obj.segments[0] : undefined;
  const pickNonEmptyStr = (...vals: unknown[]): string => {
    for (const v of vals) {
      if (typeof v === "string" && v.trim().length > 0) return v.trim();
    }
    return "";
  };
  const uploadMode: R2UploadMode | undefined =
    obj.upload_mode === "direct" || obj.upload_mode === "worker_binding"
      ? obj.upload_mode
      : undefined;

  return {
    committed: obj.committed === true,
    segment_id: pickNonEmptyStr(obj.segment_id, firstSeg?.segment_id),
    r2_key: pickNonEmptyStr(obj.r2_key, firstSeg?.object_key),
    sha256: pickNonEmptyStr(obj.sha256, firstSeg?.sha256),
    acked_seqs: Array.isArray(obj.acked_seqs) ? obj.acked_seqs : [],
    bytes_written: typeof obj.bytes_written === "number" ? obj.bytes_written : undefined,
    event_count:
      typeof obj.event_count === "number"
        ? obj.event_count
        : typeof obj.events_committed === "number"
          ? obj.events_committed
          : undefined,
    upload_mode: uploadMode,
    r2_put_ms: typeof obj.r2_put_ms === "number" ? obj.r2_put_ms : undefined,
  };
}

export class WalBackpressureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WalBackpressureError";
  }
}

export class WalRateLimitError extends Error {
  constructor(
    message: string,
    public readonly retryAfterSecs = 1,
  ) {
    super(message);
    this.name = "WalRateLimitError";
  }
}

export class WalIdempotencyConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WalIdempotencyConflictError";
  }
}

export class WalInvalidInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WalInvalidInputError";
  }
}

export class WalPermanentRejectError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
  ) {
    super(message);
    this.name = "WalPermanentRejectError";
  }
}

/**
 * Zero-loss Durable Object SQLite WAL engine.
 *
 * Durability, backpressure & isolation invariants:
 * 1. `append()` validates idempotency key length + SHA-256 body digest (409 on payload mismatch,
 *    preserving recent acked IDs across flushes), enforces per-enclave EPS/BPS token buckets with
 *    debt admission for oversized single batches on full buckets (429), and commits into SQLite
 *    BEFORE returning `{ accepted: true }`.
 * 2. `flushNow()` sends pending rows bounded to <=12 MiB raw / <=17 MiB encoded JSON per call to
 *    the customer's isolated enclave container and DELETES rows ONLY AFTER receiving a verified
 *    `ContainerIngestCommitAck` containing:
 *    - `committed === true`
 *    - non-empty `segment_id`
 *    - `r2_key` strictly inside `enclaves/<enclave_id>/`
 *    - valid 64-hex `sha256`
 *    - `acked_seqs` matching a non-empty subset of sent `seq` values.
 * 3. Transient errors (5xx, timeouts, network errors, cold-boot failures, unverified receipts)
 *    NEVER delete or dead-letter acknowledged logs! Rows remain in `wal_batches` retrying with
 *    capped exponential backoff `min(60_000, 1_000 * 2^min(attempts, 6))`, letting `max_wal_bytes`
 *    apply HTTP 503 backpressure to new ingest instead of destroying durable logs.
 * 4. Permanent batch rejects (`400`, `409`, `413`, `422`) binary-split multi-batch chunks so
 *    healthy batches commit cleanly; ONLY a single batch that fails permanently is moved to
 *    `wal_dead_letter` with its FULL payload preserved for inspection and replay.
 */
export class EnclaveWalEngine {
  private flushInFlight = false;
  private epsTokens: number | null = null;
  private bpsTokens: number | null = null;
  private lastBucketRefillMs: number | null = null;
  private earliestAlarmMs: number | null = null;

  constructor(
    private readonly storage: WalStorageAdapter,
    private readonly flusher: ContainerBatchFlusher,
    private readonly alarms: AlarmScheduler,
    private readonly nowMs: () => number = () => Date.now(),
  ) {
    this.storage.initSchema();
  }

  configure(
    enclaveId: string,
    slug: string,
    planTier: string,
    rawPolicy?: Partial<EnclaveSleepPolicy>,
    limits?: {
      eps_cap?: number;
      bytes_per_sec_cap?: number;
      container_instance_type?: ContainerInstanceType;
    },
  ): void {
    const existingId = this.storage.getMeta("enclave_id");
    if (existingId && existingId !== enclaveId) {
      throw new Error("WAL Durable Object is pinned to a different enclave_id");
    }
    const policy = normalizeSleepPolicy(rawPolicy, planTier);
    this.storage.setMeta("enclave_id", enclaveId);
    this.storage.setMeta("slug", slug);
    this.storage.setMeta("plan_tier", planTier);
    this.storage.setMeta("sleep_policy", JSON.stringify(policy));
    if (limits?.eps_cap !== undefined && Number.isFinite(limits.eps_cap) && limits.eps_cap > 0) {
      this.storage.setMeta("eps_cap", String(Math.floor(limits.eps_cap)));
    }
    if (
      limits?.bytes_per_sec_cap !== undefined &&
      Number.isFinite(limits.bytes_per_sec_cap) &&
      limits.bytes_per_sec_cap > 0
    ) {
      this.storage.setMeta("bytes_per_sec_cap", String(Math.floor(limits.bytes_per_sec_cap)));
    }
    if (limits?.container_instance_type) {
      this.storage.setMeta("container_instance_type", limits.container_instance_type);
    }
    this.storage.setMeta("shredded", "false");
  }

  getSleepPolicy(): EnclaveSleepPolicy {
    const raw = this.storage.getMeta("sleep_policy");
    const planTier = this.storage.getMeta("plan_tier") ?? "starter";
    if (!raw) return normalizeSleepPolicy(undefined, planTier);
    try {
      return normalizeSleepPolicy(JSON.parse(raw) as Partial<EnclaveSleepPolicy>, planTier);
    } catch {
      return normalizeSleepPolicy(undefined, planTier);
    }
  }

  getInstanceType(): ContainerInstanceType | undefined {
    const raw = this.storage.getMeta("container_instance_type");
    if (
      raw === "standard-1" ||
      raw === "standard-2" ||
      raw === "standard-3" ||
      raw === "standard-4"
    ) {
      return raw;
    }
    return undefined;
  }

  private assertPinnedEnclave(enclaveId: string): void {
    if (this.storage.getMeta("shredded") === "true") {
      throw new Error("enclave WAL has been shredded");
    }
    const pinned = this.storage.getMeta("enclave_id");
    if (!pinned) {
      throw new Error("enclave WAL is not configured");
    }
    if (pinned !== enclaveId) {
      throw new Error("cross-enclave WAL access denied");
    }
  }

  /**
   * Schedules a DO alarm strictly if no alarm is set yet or if `targetMs` is earlier than the
   * currently scheduled alarm — NEVER pushes an already-sooner alarm backward!
   */
  private async scheduleAlarmIfEarlier(targetMs: number): Promise<void> {
    const currentAlarmMs = await this.alarms.getAlarm();
    if (currentAlarmMs === null || targetMs < currentAlarmMs) {
      await this.alarms.setAlarm(targetMs);
      this.earliestAlarmMs = targetMs;
    } else {
      this.earliestAlarmMs = currentAlarmMs;
    }
  }

  /**
   * Per-enclave token bucket check with debt admission for oversized single batches:
   * if `cost > burst`, admits the batch whenever the bucket is full (`tokens >= burst - 1e-6`),
   * allowing `tokens` to go negative (debt) and naturally pacing subsequent batches with accurate
   * `Retry-After` until replenished.
   */
  private checkRateLimit(events: number, bytes: number, now: number): void {
    const epsCapRaw = Number(this.storage.getMeta("eps_cap") ?? "0");
    const bpsCapRaw = Number(this.storage.getMeta("bytes_per_sec_cap") ?? "0");
    const epsCap = Number.isFinite(epsCapRaw) && epsCapRaw > 0 ? epsCapRaw : 0;
    const bpsCap = Number.isFinite(bpsCapRaw) && bpsCapRaw > 0 ? bpsCapRaw : 0;
    if (epsCap === 0 && bpsCap === 0) return;

    const epsBurst = epsCap * TOKEN_BUCKET_BURST_SECS;
    const bpsBurst = bpsCap * TOKEN_BUCKET_BURST_SECS;

    if (this.lastBucketRefillMs === null) {
      this.epsTokens = epsBurst;
      this.bpsTokens = bpsBurst;
      this.lastBucketRefillMs = now;
    } else {
      const elapsedSecs = Math.max(0, (now - this.lastBucketRefillMs) / 1000);
      if (epsCap > 0) {
        this.epsTokens = Math.min(epsBurst, (this.epsTokens ?? epsBurst) + elapsedSecs * epsCap);
      }
      if (bpsCap > 0) {
        this.bpsTokens = Math.min(bpsBurst, (this.bpsTokens ?? bpsBurst) + elapsedSecs * bpsCap);
      }
      this.lastBucketRefillMs = now;
    }

    if (epsCap > 0) {
      const curEps = this.epsTokens ?? epsBurst;
      const admitEps =
        curEps >= events || (events > epsBurst && curEps >= epsBurst - 1e-6);
      if (!admitEps) {
        const required = events > epsBurst ? epsBurst : events;
        const deficit = Math.max(0, required - curEps);
        const retrySecs = Math.max(1, Math.ceil(deficit / epsCap));
        throw new WalRateLimitError(
          `enclave EPS cap exceeded (${epsCap} events/sec)`,
          retrySecs,
        );
      }
    }

    if (bpsCap > 0) {
      const curBps = this.bpsTokens ?? bpsBurst;
      const admitBps =
        curBps >= bytes || (bytes > bpsBurst && curBps >= bpsBurst - 1e-6);
      if (!admitBps) {
        const required = bytes > bpsBurst ? bpsBurst : bytes;
        const deficit = Math.max(0, required - curBps);
        const retrySecs = Math.max(1, Math.ceil(deficit / bpsCap));
        throw new WalRateLimitError(
          `enclave ingest bandwidth cap exceeded (${bpsCap} bytes/sec)`,
          retrySecs,
        );
      }
    }

    if (epsCap > 0) {
      this.epsTokens = (this.epsTokens ?? epsBurst) - events;
    }
    if (bpsCap > 0) {
      this.bpsTokens = (this.bpsTokens ?? bpsBurst) - bytes;
    }
  }

  async append(req: WalAppendRequest): Promise<WalAppendResult> {
    this.assertPinnedEnclave(req.enclave_id);

    if (!req.batch_id || req.batch_id.length > MAX_IDEMPOTENCY_KEY_LEN) {
      throw new WalInvalidInputError(
        `batch_id / X-Idempotency-Key must be 1..=${MAX_IDEMPOTENCY_KEY_LEN} characters`,
      );
    }
    const payloadSha = (req.payload_sha256 ?? "").trim().toLowerCase();
    if (!isValidSha256Hex(payloadSha)) {
      throw new WalInvalidInputError("payload_sha256 must be a 64-character lowercase hex digest");
    }

    // 1. Check pending WAL rows for idempotent retry or conflicting reuse of batch_id.
    const existing = this.storage.getBatchById(req.batch_id);
    if (existing) {
      if (existing.payload_sha256 !== payloadSha) {
        throw new WalIdempotencyConflictError(
          `batch_id '${req.batch_id}' already exists with a different payload digest`,
        );
      }
      const totals = this.storage.pendingTotals();
      return {
        accepted: true,
        duplicate: true,
        batch_id: req.batch_id,
        seq: existing.seq,
        pending_batches: totals.count,
        pending_bytes: totals.bytes,
        flush_triggered: false,
      };
    }

    // 2. Check post-flush acked ledger so late collector retries never duplicate committed events.
    const acked = this.storage.getAckedBatchById(req.batch_id);
    if (acked) {
      if (acked.payload_sha256 !== payloadSha) {
        throw new WalIdempotencyConflictError(
          `batch_id '${req.batch_id}' was already committed with a different payload digest`,
        );
      }
      const totals = this.storage.pendingTotals();
      return {
        accepted: true,
        duplicate: true,
        batch_id: req.batch_id,
        seq: 0,
        pending_batches: totals.count,
        pending_bytes: totals.bytes,
        flush_triggered: false,
      };
    }

    const now = this.nowMs();
    // 3. Enforce per-enclave EPS & BPS caps (with debt admission for oversized single batches).
    this.checkRateLimit(Math.max(1, req.event_count), Math.max(1, req.byte_len), now);

    const policy = this.getSleepPolicy();
    const before = this.storage.pendingTotals();
    if (before.bytes + req.byte_len > policy.max_wal_bytes) {
      throw new WalBackpressureError(
        `enclave WAL buffer full (${before.bytes} + ${req.byte_len} > ${policy.max_wal_bytes} bytes)`,
      );
    }

    const seq = this.storage.insertBatch(
      { ...req, payload_sha256: payloadSha, source_type: req.source_type ?? null },
      now,
    );
    this.incrementCounter("total_acked_batches", 1);

    const after = this.storage.pendingTotals();
    const shouldFlushNow =
      after.bytes >= policy.wal_flush_threshold_bytes || after.count >= BATCH_COUNT_FLUSH_TRIGGER;

    // Respect persisted retry backoff (`next_retry_at_ms`) so incoming traffic during a
    // container outage never overrides backoff and thrashes container restarts.
    // Never push an already-sooner alarm backward!
    const nextRetryRaw = this.storage.getMeta("next_retry_at_ms");
    const nextRetryAt = nextRetryRaw ? Number(nextRetryRaw) : 0;
    const inBackoff = Number.isFinite(nextRetryAt) && nextRetryAt > now;
    const { effectiveFlushSecs } = this.resolveFlushInterval(policy, now);

    if (inBackoff) {
      await this.scheduleAlarmIfEarlier(nextRetryAt);
    } else if (shouldFlushNow) {
      await this.scheduleAlarmIfEarlier(now + 50);
    } else {
      await this.scheduleAlarmIfEarlier(now + effectiveFlushSecs * 1000);
    }

    return {
      accepted: true,
      duplicate: false,
      batch_id: req.batch_id,
      seq,
      pending_batches: after.count,
      pending_bytes: after.bytes,
      flush_triggered: shouldFlushNow && !inBackoff,
    };
  }

  async flushNow(expectedEnclaveId?: string): Promise<WalFlushReport> {
    const started = this.nowMs();
    const enclaveId = this.storage.getMeta("enclave_id");
    const slug = this.storage.getMeta("slug") ?? "";
    if (!enclaveId || this.storage.getMeta("shredded") === "true") {
      return {
        flushed_batches: 0,
        flushed_bytes: 0,
        pending_batches: 0,
        pending_bytes: 0,
        flush_latency_ms: 0,
      };
    }
    if (expectedEnclaveId && expectedEnclaveId !== enclaveId) {
      throw new Error("cross-enclave WAL flush denied");
    }
    if (this.flushInFlight) {
      const totals = this.storage.pendingTotals();
      return {
        flushed_batches: 0,
        flushed_bytes: 0,
        pending_batches: totals.count,
        pending_bytes: totals.bytes,
        flush_latency_ms: 0,
      };
    }

    this.flushInFlight = true;
    try {
      let totalFlushedBatches = 0;
      let totalFlushedBytes = 0;
      let totalDeadLettered = 0;
      let lastAck: ContainerIngestCommitAck | undefined;
      let lastWakeLatencyMs: number | undefined;
      let transientError: string | undefined;

      for (let round = 0; round < MAX_FLUSH_ROUNDS_PER_CALL; round++) {
        const rows = this.storage.listPendingBatches(
          MAX_BATCHES_PER_FLUSH,
          MAX_FLUSH_RAW_BYTES,
          MAX_FLUSH_ENCODED_BYTES,
        );
        if (rows.length === 0) {
          break;
        }

        // FIFO chunk queue supports binary-splitting on permanent batch rejects (400/409/413/422)
        // so healthy batches flush cleanly while isolating strictly poison single batches.
        const sendable: WalBatchRow[] = [];
        const authBySeq = new Map<number, WalBatchAuth>();
        for (const r of rows) {
          if (r.auth_json !== null) {
            const auth = parseStoredAuth(r.auth_json);
            if (!auth) {
              // Without its token details the batch must not be sent: nano-spool would store it unbound.
              const msg = "stored token details are damaged";
              this.storage.markBatchAttemptFailure([r.seq], msg);
              totalDeadLettered += this.storage.moveBatchesToDeadLetter([r], msg, null, this.nowMs());
              this.storage.setMeta("last_error", `dead-lettered 1 batch(es): ${msg}`);
              continue;
            }
            authBySeq.set(r.seq, auth);
          }
          sendable.push(r);
        }
        const chunkQueue: WalBatchRow[][] = sendable.length > 0 ? [sendable] : [];
        while (chunkQueue.length > 0) {
          const chunk = chunkQueue.shift()!;
          const sentSeqs = chunk.map((r) => r.seq);
          const sentSeqSet = new Set(sentSeqs);
          const payloadItems: WalFlushBatchItem[] = chunk.map((r) => {
            const item: WalFlushBatchItem = {
              seq: r.seq,
              batch_id: r.batch_id,
              endpoint: r.endpoint,
              content_type: r.content_type,
              content_encoding: r.content_encoding,
              event_count: r.event_count,
              payload_b64: r.payload_b64,
              payload_sha256: r.payload_sha256,
              byte_len: r.byte_len,
              created_at_ms: r.created_at_ms,
            };
            if (r.source_type !== null && r.source_type.length > 0) {
              item.source_type = r.source_type;
            }
            const auth = authBySeq.get(r.seq);
            if (auth) {
              item.auth = auth;
            }
            return item;
          });

          try {
            const { ack, wakeLatencyMs } = await this.flusher.flushToContainer(
              enclaveId,
              slug,
              payloadItems,
              this.getInstanceType(),
            );
            const ackError = validateCommitAck(enclaveId, sentSeqSet, ack);
            if (ackError) {
              throw new Error(`unverified container commit ack: ${ackError}`);
            }

            const ackedSet = new Set(ack.acked_seqs);
            const ackedRows = chunk.filter((r) => ackedSet.has(r.seq));
            const flushedBytes = ackedRows.reduce((acc, r) => acc + r.byte_len, 0);
            const now = this.nowMs();

            // ZERO-LOSS INVARIANT: record acked IDs + delete ONLY verified acked seqs AFTER R2+PG commit!
            this.storage.recordAckedBatchIds(
              ackedRows.map((r) => ({
                batch_id: r.batch_id,
                payload_sha256: r.payload_sha256,
                acked_at_ms: now,
              })),
              ACKED_ID_RETENTION_MS,
              now,
            );
            const deletedCount = this.storage.deleteBatchesBySeqs(ack.acked_seqs);
            totalFlushedBatches += deletedCount;
            totalFlushedBytes += flushedBytes;
            lastAck = ack;
            if (wakeLatencyMs !== undefined) {
              lastWakeLatencyMs = wakeLatencyMs;
            }
            this.incrementCounter("total_flushed_batches", deletedCount);
            this.incrementCounter("total_flushed_bytes", flushedBytes);
            this.storage.setMeta("last_flush_at_ms", String(now));
            this.storage.setMeta("last_flush_ms", String(Math.max(0, now - started)));
            this.storage.setMeta("last_r2_key", ack.r2_key);
            this.storage.setMeta("last_error", "");
            this.storage.setMeta("consecutive_failures", "0");
            this.storage.setMeta("next_retry_at_ms", "");
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const now = this.nowMs();
            const isPermanent =
              err instanceof WalPermanentRejectError && isPermanentBatchReject(err.statusCode);

            if (isPermanent) {
              if (chunk.length > 1) {
                const mid = Math.floor(chunk.length / 2);
                chunkQueue.unshift(chunk.slice(0, mid), chunk.slice(mid));
                continue;
              }
              // Single-batch permanent rejection: dead-letter strictly this 1 batch with FULL payload preserved.
              this.storage.markBatchAttemptFailure(sentSeqs, msg);
              const moved = this.storage.moveBatchesToDeadLetter(chunk, msg, err.statusCode, now);
              totalDeadLettered += moved;
              this.storage.setMeta("last_error", `dead-lettered ${moved} batch(es): ${msg}`);
              continue;
            }

            // TRANSIENT error (5xx, timeout, network error, cold boot, unverified receipt):
            // NEVER dead-letter or delete acknowledged logs! Retry with capped exponential backoff
            // `min(60_000, 1_000 * 2^min(attempts, 6))` and let max_wal_bytes apply 503 backpressure.
            this.storage.markBatchAttemptFailure(sentSeqs, msg);
            this.storage.setMeta("last_error", msg);
            const attempts = this.incrementCounter("consecutive_failures", 1);
            const backoffMs = Math.min(
              MAX_RETRY_BACKOFF_MS,
              BASE_RETRY_BACKOFF_MS * Math.pow(2, Math.min(attempts, 6)),
            );
            const retryAt = now + backoffMs;
            this.storage.setMeta("next_retry_at_ms", String(retryAt));
            await this.alarms.setAlarm(retryAt);
            this.earliestAlarmMs = retryAt;
            transientError = msg;
            break;
          }
        }

        if (transientError) {
          break;
        }
      }

      const remaining = this.storage.pendingTotals();
      if (!transientError) {
        if (remaining.count > 0) {
          await this.scheduleAlarmIfEarlier(this.nowMs() + 250);
        } else {
          this.storage.setMeta("next_retry_at_ms", "");
          await this.alarms.deleteAlarm();
          this.earliestAlarmMs = null;
        }
      }

      return {
        flushed_batches: totalFlushedBatches,
        flushed_bytes: totalFlushedBytes,
        pending_batches: remaining.count,
        pending_bytes: remaining.bytes,
        dead_lettered: totalDeadLettered > 0 ? totalDeadLettered : undefined,
        segment_id: lastAck?.segment_id,
        r2_key: lastAck?.r2_key,
        sha256: lastAck?.sha256,
        upload_mode: lastAck?.upload_mode,
        r2_put_ms: lastAck?.r2_put_ms,
        wake_latency_ms: lastWakeLatencyMs,
        flush_latency_ms: Math.max(0, this.nowMs() - started),
        error: transientError,
      };
    } finally {
      this.flushInFlight = false;
    }
  }

  listDeadLetters(expectedEnclaveId?: string, limit = 100): WalDeadLetterListResponse {
    const enclaveId = this.storage.getMeta("enclave_id") ?? "";
    if (expectedEnclaveId && enclaveId && expectedEnclaveId !== enclaveId) {
      throw new Error("cross-enclave WAL dead-letter access denied");
    }
    const clampedLimit = Math.max(1, Math.min(1_000, Math.floor(limit)));
    const rows = this.storage.listDeadLetters(clampedLimit);
    const count = this.storage.deadLetterCount();
    const items: WalDeadLetterMetadata[] = rows.map((r) => ({
      id: r.id,
      seq: r.seq,
      batch_id: r.batch_id,
      endpoint: r.endpoint,
      content_type: r.content_type,
      content_encoding: r.content_encoding,
      source_type: r.source_type,
      event_count: r.event_count,
      byte_len: r.byte_len,
      payload_sha256: r.payload_sha256,
      attempts: r.attempts,
      error_status: r.error_status,
      reason: r.reason,
      dead_lettered_at_ms: r.dead_lettered_at_ms,
      has_payload: r.payload_base64.length > 0,
    }));
    return {
      count,
      dead_letter_count: count,
      items,
    };
  }

  async replayDeadLetters(
    expectedEnclaveId?: string,
    opts?: { ids?: number[]; batchIds?: string[]; limit?: number },
  ): Promise<WalDeadLetterReplayResponse> {
    if (this.storage.getMeta("shredded") === "true") {
      throw new Error("enclave WAL has been shredded");
    }
    const enclaveId = this.storage.getMeta("enclave_id") ?? "";
    if (expectedEnclaveId && enclaveId && expectedEnclaveId !== enclaveId) {
      throw new Error("cross-enclave WAL dead-letter replay denied");
    }
    const now = this.nowMs();
    const { replayed, batchIds } = this.storage.replayDeadLetters({
      ids: opts?.ids,
      batchIds: opts?.batchIds,
      limit: opts?.limit,
      nowMs: now,
    });
    if (replayed > 0) {
      this.storage.setMeta("next_retry_at_ms", "");
      this.storage.setMeta("consecutive_failures", "0");
      await this.scheduleAlarmIfEarlier(now + 50);
    }
    const totals = this.storage.pendingTotals();
    return {
      replayed,
      batch_ids: batchIds,
      remaining_dead_letter: this.storage.deadLetterCount(),
      pending_batches: totals.count,
      pending_bytes: totals.bytes,
    };
  }

  private resolveFlushInterval(
    policy: EnclaveSleepPolicy,
    now: number,
  ): { awake: boolean; awakeUntilMs: number | null; effectiveFlushSecs: number } {
    const raw = this.storage.getMeta("container_awake_until_ms");
    const parsed = raw ? Number(raw) : 0;
    const awake = Number.isFinite(parsed) && parsed > now;
    const awakeUntilMs = awake ? parsed : null;
    const effectiveFlushSecs = awake
      ? Math.min(policy.wal_flush_interval_secs, AWAKE_WAL_FLUSH_INTERVAL_SECS)
      : policy.wal_flush_interval_secs;
    return { awake, awakeUntilMs, effectiveFlushSecs };
  }

  /**
   * Updates whether the enclave's Firecracker container is currently awake for interactive use
   * (or within its post-signup 8h warm window). While awake, incoming WAL batches flush every 5s
   * for near-real-time search; when asleep, the tier's sleep-friendly `wal_flush_interval_secs`
   * (1–5m) applies. When transitioning to awake with buffered batches (`flushPending = true`),
   * immediately schedules a drain alarm so queued logs become searchable right away.
   */
  async setContainerAwakeState(
    enclaveId: string,
    awake: boolean,
    awakeUntilMs: number,
    flushPending = false,
  ): Promise<{
    container_awake: boolean;
    container_awake_until_ms: number | null;
    effective_flush_interval_secs: number;
    flush_scheduled: boolean;
  }> {
    this.assertPinnedEnclave(enclaveId);
    const now = this.nowMs();
    const policy = this.getSleepPolicy();
    if (awake && Number.isFinite(awakeUntilMs) && awakeUntilMs > now) {
      this.storage.setMeta("container_awake_until_ms", String(Math.floor(awakeUntilMs)));
    } else {
      this.storage.setMeta("container_awake_until_ms", "0");
    }
    const resolved = this.resolveFlushInterval(policy, now);
    let flushScheduled = false;
    if (resolved.awake) {
      const totals = this.storage.pendingTotals();
      const nextRetryRaw = this.storage.getMeta("next_retry_at_ms");
      const nextRetryAt = nextRetryRaw ? Number(nextRetryRaw) : 0;
      const inBackoff = Number.isFinite(nextRetryAt) && nextRetryAt > now;
      if (totals.count > 0 && !inBackoff) {
        const targetMs = flushPending ? now + 50 : now + resolved.effectiveFlushSecs * 1000;
        await this.scheduleAlarmIfEarlier(targetMs);
        flushScheduled = true;
      }
    }
    return {
      container_awake: resolved.awake,
      container_awake_until_ms: resolved.awakeUntilMs,
      effective_flush_interval_secs: resolved.effectiveFlushSecs,
      flush_scheduled: flushScheduled,
    };
  }

  status(expectedEnclaveId?: string): WalStatusSnapshot {
    const enclaveId = this.storage.getMeta("enclave_id") ?? "";
    if (expectedEnclaveId && enclaveId && expectedEnclaveId !== enclaveId) {
      throw new Error("cross-enclave WAL status denied");
    }
    const now = this.nowMs();
    const policy = this.getSleepPolicy();
    const { awake, awakeUntilMs, effectiveFlushSecs } = this.resolveFlushInterval(policy, now);
    const totals = this.storage.pendingTotals();
    const deadLetterCount = this.storage.deadLetterCount();
    const lastFlushAtRaw = this.storage.getMeta("last_flush_at_ms");
    const lastFlushMsRaw = this.storage.getMeta("last_flush_ms");
    const nextRetryAtRaw = this.storage.getMeta("next_retry_at_ms");
    const lastError = this.storage.getMeta("last_error");
    return {
      enclave_id: enclaveId,
      slug: this.storage.getMeta("slug") ?? "",
      pending_batches: totals.count,
      pending_bytes: totals.bytes,
      dead_letter_batches: deadLetterCount,
      dead_letter_count: deadLetterCount,
      total_acked_batches: this.getCounter("total_acked_batches"),
      total_flushed_batches: this.getCounter("total_flushed_batches"),
      total_flushed_bytes: this.getCounter("total_flushed_bytes"),
      last_flush_at_ms: lastFlushAtRaw ? Number(lastFlushAtRaw) : null,
      last_flush_ms: lastFlushMsRaw ? Number(lastFlushMsRaw) : null,
      next_retry_at_ms: nextRetryAtRaw ? Number(nextRetryAtRaw) : null,
      last_r2_key: this.storage.getMeta("last_r2_key") || null,
      last_error: lastError && lastError.length > 0 ? lastError : null,
      container_awake: awake,
      container_awake_until_ms: awakeUntilMs,
      effective_flush_interval_secs: effectiveFlushSecs,
      sleep_policy: policy,
    };
  }

  async shred(expectedEnclaveId?: string): Promise<{ shredded: true; deleted_batches: number }> {
    const existing = this.storage.getMeta("enclave_id");
    if (expectedEnclaveId && existing && existing !== expectedEnclaveId) {
      throw new Error("cross-enclave WAL shred denied");
    }
    await this.alarms.deleteAlarm();
    this.earliestAlarmMs = null;
    const deleted = this.storage.shredAll();
    this.storage.setMeta("shredded", "true");
    return { shredded: true, deleted_batches: deleted };
  }

  private getCounter(key: string): number {
    const raw = this.storage.getMeta(key);
    const parsed = raw ? Number(raw) : 0;
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
  }

  private incrementCounter(key: string, delta: number): number {
    const next = this.getCounter(key) + delta;
    this.storage.setMeta(key, String(next));
    return next;
  }
}

export function validateCommitAck(
  enclaveId: string,
  sentSeqs: ReadonlySet<number>,
  ack: ContainerIngestCommitAck | null | undefined,
): string | null {
  if (!ack || typeof ack !== "object") return "missing ack object";
  if (ack.committed !== true) return "committed !== true";
  if (typeof ack.segment_id !== "string" || ack.segment_id.trim().length === 0) {
    return "missing segment_id";
  }
  if (typeof ack.r2_key !== "string" || ack.r2_key.trim().length === 0) {
    return "missing r2_key";
  }
  const keyErr = validateSafeR2Key(enclaveId, ack.r2_key);
  if (keyErr) return keyErr;
  if (typeof ack.sha256 !== "string" || !isValidSha256Hex(ack.sha256.trim().toLowerCase())) {
    return "invalid segment sha256";
  }
  if (!Array.isArray(ack.acked_seqs) || ack.acked_seqs.length === 0) {
    return "acked_seqs must be a non-empty array";
  }
  const seen = new Set<number>();
  for (const seq of ack.acked_seqs) {
    if (!Number.isInteger(seq) || !sentSeqs.has(seq) || seen.has(seq)) {
      return `invalid or duplicate acked seq ${String(seq)}`;
    }
    seen.add(seq);
  }
  return null;
}

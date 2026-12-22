import { describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class MockDurableObject {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

import { INTERNAL_DO_SECRET_HEADER } from "../src/auth.js";
import {
  BATCH_COUNT_FLUSH_TRIGGER,
  EnclaveWalEngine,
  MAX_FLUSH_ENCODED_BYTES,
  MAX_FLUSH_RAW_BYTES,
  WalBackpressureError,
  WalIdempotencyConflictError,
  WalPermanentRejectError,
  WalRateLimitError,
  estimateEncodedBatchBytes,
  isPermanentBatchReject,
  parseContainerCommitAck,
  type AlarmScheduler,
  type ContainerBatchFlusher,
  type WalAckedIdRecord,
  type WalBatchRow,
  type WalDeadLetterReplayOptions,
  type WalDeadLetterRow,
  type WalStorageAdapter,
} from "../src/enclave-wal-core.js";
import { DurableObjectSqlWalAdapter, EnclaveWalDO } from "../src/enclave-wal-do.js";
import type {
  CloudflareWorkerEnv,
  ContainerIngestCommitAck,
  WalAppendRequest,
  WalFlushBatchItem,
} from "../src/types.js";

class InMemoryWalStorage implements WalStorageAdapter {
  meta = new Map<string, string>();
  rows: WalBatchRow[] = [];
  ackedIds = new Map<string, WalAckedIdRecord>();
  deadLetters: WalDeadLetterRow[] = [];
  nextSeq = 1;
  nextDeadLetterId = 1;

  initSchema(): void {}
  getMeta(key: string): string | null {
    return this.meta.get(key) ?? null;
  }
  setMeta(key: string, value: string): void {
    this.meta.set(key, value);
  }
  getBatchById(batchId: string): { seq: number; payload_sha256: string } | null {
    const found = this.rows.find((r) => r.batch_id === batchId);
    return found ? { seq: found.seq, payload_sha256: found.payload_sha256 } : null;
  }
  getAckedBatchById(batchId: string): WalAckedIdRecord | null {
    return this.ackedIds.get(batchId) ?? null;
  }
  recordAckedBatchIds(records: WalAckedIdRecord[], maxAgeMs: number, nowMs: number): void {
    for (const r of records) this.ackedIds.set(r.batch_id, r);
    const cutoff = nowMs - maxAgeMs;
    for (const [k, v] of this.ackedIds.entries()) {
      if (v.acked_at_ms < cutoff) this.ackedIds.delete(k);
    }
  }
  insertBatch(req: WalAppendRequest, createdAtMs: number): number {
    const seq = this.nextSeq++;
    this.rows.push({
      seq,
      batch_id: req.batch_id,
      endpoint: req.endpoint,
      content_type: req.content_type,
      content_encoding: req.content_encoding,
      source_type: req.source_type ?? null,
      event_count: req.event_count,
      payload_b64: req.payload_b64,
      payload_sha256: req.payload_sha256,
      byte_len: req.byte_len,
      created_at_ms: createdAtMs,
      attempts: 0,
      last_error: null,
    });
    return seq;
  }
  pendingTotals(): { count: number; bytes: number } {
    return {
      count: this.rows.length,
      bytes: this.rows.reduce((sum, r) => sum + r.byte_len, 0),
    };
  }
  deadLetterCount(): number {
    return this.deadLetters.length;
  }
  listPendingBatches(
    maxBatches: number,
    maxRawBytes: number,
    maxEncodedBytes: number = MAX_FLUSH_ENCODED_BYTES,
  ): WalBatchRow[] {
    const out: WalBatchRow[] = [];
    let rawBytes = 0;
    let encodedBytes = 0;
    for (const r of this.rows.slice(0, maxBatches)) {
      const estEncoded = estimateEncodedBatchBytes(r.byte_len);
      if (
        out.length > 0 &&
        (rawBytes + r.byte_len > maxRawBytes || encodedBytes + estEncoded > maxEncodedBytes)
      ) {
        break;
      }
      out.push({ ...r });
      rawBytes += r.byte_len;
      encodedBytes += estEncoded;
    }
    return out;
  }
  deleteBatchesBySeqs(seqs: number[]): number {
    const set = new Set(seqs);
    const before = this.rows.length;
    this.rows = this.rows.filter((r) => !set.has(r.seq));
    return before - this.rows.length;
  }
  markBatchAttemptFailure(seqs: number[], errMsg: string): void {
    const set = new Set(seqs);
    for (const r of this.rows) {
      if (set.has(r.seq)) {
        r.attempts += 1;
        r.last_error = errMsg;
      }
    }
  }
  moveBatchesToDeadLetter(
    rows: WalBatchRow[],
    reason: string,
    errorStatus: number | null,
    deadLetteredAtMs: number,
  ): number {
    const set = new Set(rows.map((r) => r.seq));
    for (const r of rows) {
      this.deadLetters.push({
        id: this.nextDeadLetterId++,
        seq: r.seq,
        batch_id: r.batch_id,
        endpoint: r.endpoint,
        content_type: r.content_type,
        content_encoding: r.content_encoding,
        source_type: r.source_type,
        event_count: r.event_count,
        byte_len: r.byte_len,
        payload_base64: r.payload_b64,
        payload_sha256: r.payload_sha256,
        attempts: r.attempts + 1,
        error_status: errorStatus,
        reason,
        created_at_ms: r.created_at_ms,
        dead_lettered_at_ms: deadLetteredAtMs,
      });
    }
    this.rows = this.rows.filter((r) => !set.has(r.seq));
    return rows.length;
  }
  listDeadLetters(limit = 100): WalDeadLetterRow[] {
    return [...this.deadLetters].reverse().slice(0, limit).map((r) => ({ ...r }));
  }
  replayDeadLetters(opts?: WalDeadLetterReplayOptions): { replayed: number; batchIds: string[] } {
    const limit = opts?.limit ?? 1_000;
    const idFilter = opts?.ids && opts.ids.length > 0 ? new Set(opts.ids) : null;
    const batchIdFilter = opts?.batchIds && opts.batchIds.length > 0 ? new Set(opts.batchIds) : null;
    const replayedIds = new Set<number>();
    const batchIds: string[] = [];

    for (const row of this.deadLetters) {
      if (batchIds.length >= limit) break;
      if (idFilter && !idFilter.has(row.id)) continue;
      if (batchIdFilter && !batchIdFilter.has(row.batch_id)) continue;
      if (!row.payload_base64) continue;
      if (!this.getBatchById(row.batch_id)) {
        this.ackedIds.delete(row.batch_id);
        this.rows.push({
          seq: this.nextSeq++,
          batch_id: row.batch_id,
          endpoint: row.endpoint,
          content_type: row.content_type,
          content_encoding: row.content_encoding,
          source_type: row.source_type,
          event_count: row.event_count,
          payload_b64: row.payload_base64,
          payload_sha256: row.payload_sha256,
          byte_len: row.byte_len,
          created_at_ms: row.created_at_ms || (opts?.nowMs ?? Date.now()),
          attempts: 0,
          last_error: null,
        });
      }
      replayedIds.add(row.id);
      batchIds.push(row.batch_id);
    }
    this.deadLetters = this.deadLetters.filter((r) => !replayedIds.has(r.id));
    return { replayed: batchIds.length, batchIds };
  }
  shredAll(): number {
    const n = this.rows.length;
    this.rows = [];
    this.ackedIds.clear();
    this.deadLetters = [];
    this.meta.clear();
    return n;
  }
}

class MockAlarmScheduler implements AlarmScheduler {
  scheduledAt: number | null = null;
  setAlarmCalls = 0;
  async getAlarm(): Promise<number | null> {
    return this.scheduledAt;
  }
  async setAlarm(ms: number): Promise<void> {
    this.scheduledAt = ms;
    this.setAlarmCalls += 1;
  }
  async deleteAlarm(): Promise<void> {
    this.scheduledAt = null;
  }
}

/**
 * Lightweight SQL mock for testing the real `EnclaveWalDO` HTTP endpoints
 * (`/__internal/stats`, `/__internal/dead-letter`, `/__internal/dead-letter/replay`, `/append`, `/flush`).
 */
function makeFakeWalDoSql() {
  const meta = new Map<string, string>();
  let batches: WalBatchRow[] = [];
  const acked = new Map<string, WalAckedIdRecord>();
  let dlq: WalDeadLetterRow[] = [];
  let nextSeq = 1;
  let nextDlqId = 1;

  const exec = (rawQuery: string, ...args: unknown[]) => {
    const q = rawQuery.replace(/\s+/g, " ").trim();
    if (q.startsWith("CREATE TABLE") || q.startsWith("ALTER TABLE")) {
      return { toArray: () => [] };
    }
    if (q.startsWith("PRAGMA table_info(wal_batches)")) {
      return { toArray: () => [{ name: "source_type" }] };
    }
    if (q.startsWith("PRAGMA table_info(wal_dead_letter)")) {
      return {
        toArray: () => [
          { name: "payload_base64" },
          { name: "content_type" },
          { name: "content_encoding" },
          { name: "source_type" },
          { name: "event_count" },
          { name: "error_status" },
          { name: "created_at_ms" },
          { name: "dead_lettered_at_ms" },
        ],
      };
    }
    if (q.startsWith("SELECT value FROM wal_meta WHERE key = ?")) {
      const v = meta.get(String(args[0]));
      return { toArray: () => (v !== undefined ? [{ value: v }] : []) };
    }
    if (q.startsWith("INSERT INTO wal_meta")) {
      meta.set(String(args[0]), String(args[1]));
      return { toArray: () => [] };
    }
    if (q.startsWith("SELECT seq, payload_sha256 FROM wal_batches WHERE batch_id = ?")) {
      const f = batches.find((b) => b.batch_id === String(args[0]));
      return { toArray: () => (f ? [{ seq: f.seq, payload_sha256: f.payload_sha256 }] : []) };
    }
    if (q.startsWith("SELECT batch_id, payload_sha256, acked_at_ms FROM wal_acked_ids WHERE batch_id = ?")) {
      const f = acked.get(String(args[0]));
      return { toArray: () => (f ? [f] : []) };
    }
    if (q.startsWith("INSERT INTO wal_acked_ids")) {
      acked.set(String(args[0]), {
        batch_id: String(args[0]),
        payload_sha256: String(args[1]),
        acked_at_ms: Number(args[2]),
      });
      return { toArray: () => [] };
    }
    if (q.startsWith("DELETE FROM wal_acked_ids WHERE batch_id = ?")) {
      acked.delete(String(args[0]));
      return { toArray: () => [] };
    }
    if (q.startsWith("DELETE FROM wal_acked_ids")) {
      return { toArray: () => [] };
    }
    if (q.startsWith("INSERT INTO wal_batches")) {
      const seq = nextSeq++;
      batches.push({
        seq,
        batch_id: String(args[0]),
        endpoint: String(args[1]),
        content_type: String(args[2]),
        content_encoding: String(args[3]),
        source_type: args[4] === null || args[4] === undefined ? null : String(args[4]),
        event_count: Number(args[5]),
        byte_len: Number(args[6]),
        payload_sha256: String(args[7]),
        created_at_ms: Number(args[8]),
        attempts: 0,
        last_error: null,
        payload_b64: String(args[9]),
      });
      return { toArray: () => [] };
    }
    if (q.startsWith("SELECT seq FROM wal_batches WHERE batch_id = ?")) {
      const f = batches.find((b) => b.batch_id === String(args[0]));
      return { toArray: () => (f ? [{ seq: f.seq }] : []) };
    }
    if (q.startsWith("SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_len), 0) AS total_bytes FROM wal_batches")) {
      return {
        toArray: () => [
          { cnt: batches.length, total_bytes: batches.reduce((s, b) => s + b.byte_len, 0) },
        ],
      };
    }
    if (q.startsWith("SELECT COUNT(*) AS cnt FROM wal_dead_letter")) {
      return { toArray: () => [{ cnt: dlq.length }] };
    }
    if (q.startsWith("SELECT seq, byte_len FROM wal_batches ORDER BY seq ASC LIMIT ?")) {
      const lim = Number(args[0]);
      return {
        toArray: () =>
          batches.slice(0, lim).map((b) => ({ seq: b.seq, byte_len: b.byte_len })),
      };
    }
    if (q.startsWith("SELECT ") && q.includes("FROM wal_batches WHERE seq = ?")) {
      const f = batches.find((b) => b.seq === Number(args[0]));
      return { toArray: () => (f ? [{ ...f }] : []) };
    }
    if (q.startsWith("DELETE FROM wal_batches WHERE seq = ?")) {
      batches = batches.filter((b) => b.seq !== Number(args[0]));
      return { toArray: () => [] };
    }
    if (q.startsWith("UPDATE wal_batches SET attempts = attempts + 1")) {
      const f = batches.find((b) => b.seq === Number(args[1]));
      if (f) {
        f.attempts += 1;
        f.last_error = String(args[0]);
      }
      return { toArray: () => [] };
    }
    if (q.startsWith("INSERT INTO wal_dead_letter")) {
      dlq.push({
        id: nextDlqId++,
        seq: Number(args[0]),
        batch_id: String(args[1]),
        endpoint: String(args[2]),
        content_type: String(args[3]),
        content_encoding: String(args[4]),
        source_type: args[5] === null || args[5] === undefined ? null : String(args[5]),
        event_count: Number(args[6]),
        byte_len: Number(args[7]),
        payload_base64: String(args[8]),
        payload_sha256: String(args[9]),
        attempts: Number(args[10]),
        error_status: args[11] === null || args[11] === undefined ? null : Number(args[11]),
        reason: String(args[12]),
        created_at_ms: Number(args[13]),
        dead_lettered_at_ms: Number(args[15]),
      });
      return { toArray: () => [] };
    }
    if (q.includes("FROM wal_dead_letter ORDER BY id DESC LIMIT ?")) {
      const lim = Number(args[0]);
      return { toArray: () => [...dlq].reverse().slice(0, lim).map((r) => ({ ...r })) };
    }
    if (q.includes("FROM wal_dead_letter ORDER BY id ASC")) {
      return { toArray: () => dlq.map((r) => ({ ...r })) };
    }
    if (q.startsWith("DELETE FROM wal_dead_letter WHERE id = ?")) {
      dlq = dlq.filter((r) => r.id !== Number(args[0]));
      return { toArray: () => [] };
    }
    if (q.startsWith("DELETE FROM wal_dead_letter WHERE id IN")) {
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM wal_batches") {
      batches = [];
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM wal_dead_letter") {
      dlq = [];
      return { toArray: () => [] };
    }
    if (q === "DELETE FROM wal_meta") {
      meta.clear();
      return { toArray: () => [] };
    }
    return { toArray: () => [] };
  };

  return {
    sql: { exec } as unknown as SqlStorage,
    getBatches: () => batches,
    getDlq: () => dlq,
  };
}

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";
const ACME_ID = "01945000-0000-7000-8000-000000000001";
const GLOBEX_ID = "01945000-0000-7000-8000-000000000002";
const VALID_SHA = "a".repeat(64);
const SHA_A = "1".repeat(64);
const SHA_B = "2".repeat(64);

function makeBatchReq(
  id: string,
  overrides: Partial<WalAppendRequest> = {},
): WalAppendRequest {
  return {
    enclave_id: ACME_ID,
    slug: "acme",
    batch_id: id,
    endpoint: "/v1/direct-ocsf",
    content_type: "application/x-ndjson",
    content_encoding: "identity",
    event_count: 10,
    payload_b64: btoa(`{"batch":"${id}"}\n`),
    payload_sha256: SHA_A,
    byte_len: 1024,
    ...overrides,
  };
}

describe("EnclaveWalEngine zero-loss durability, idempotency conflict, rate limits, backoff & dead-letter", () => {
  it("never deletes WAL rows on failure/invalid ack, enforces 409 idempotency digest checks across flush, and deletes strictly after valid commit", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    let mode: "fail" | "bad_r2_prefix" | "bad_sha" | "commit" = "fail";
    let clock = 1_700_000_000_000;
    const flushChunks: number[] = [];

    const flusher: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, _slug, batches) => {
        if (mode === "fail") throw new Error("container crashed mid-parse");
        if (mode === "bad_r2_prefix") {
          const ack: ContainerIngestCommitAck = {
            committed: true,
            segment_id: "seg-1",
            r2_key: `enclaves/${GLOBEX_ID}/segments/seg-1.seg`,
            sha256: VALID_SHA,
            acked_seqs: batches.map((b) => b.seq),
          };
          return { ack };
        }
        if (mode === "bad_sha") {
          const ack: ContainerIngestCommitAck = {
            committed: true,
            segment_id: "seg-1",
            r2_key: `enclaves/${enclaveId}/segments/seg-1.seg`,
            sha256: "not-a-sha",
            acked_seqs: batches.map((b) => b.seq),
          };
          return { ack };
        }
        flushChunks.push(batches.length);
        return {
          ack: {
            committed: true,
            segment_id: "seg-1",
            r2_key: `enclaves/${enclaveId}/segments/seg-1.seg`,
            sha256: VALID_SHA,
            acked_seqs: batches.map((b) => b.seq),
          },
          wakeLatencyMs: 620,
        };
      },
    };

    const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
    wal.configure(ACME_ID, "acme", "hobby");

    const r1 = await wal.append(makeBatchReq("batch-1", { payload_sha256: SHA_A }));
    expect(r1.accepted).toBe(true);
    expect(r1.duplicate).toBe(false);

    // Same batch_id + same payload_sha256 -> idempotent duplicate.
    const dup = await wal.append(makeBatchReq("batch-1", { payload_sha256: SHA_A }));
    expect(dup.duplicate).toBe(true);

    // Same batch_id + DIFFERENT payload_sha256 -> 409 Conflict (never silently dropped!).
    await expect(
      wal.append(makeBatchReq("batch-1", { payload_sha256: SHA_B })),
    ).rejects.toBeInstanceOf(WalIdempotencyConflictError);

    // Failure preserves rows and sets next_retry_at_ms backoff; new append honours backoff!
    const failReport = await wal.flushNow(ACME_ID);
    expect(failReport.flushed_batches).toBe(0);
    expect(alarms.scheduledAt).toBe(clock + 2_000);
    await wal.append(
      makeBatchReq("batch-during-backoff", {
        payload_sha256: SHA_B,
        byte_len: 16 * 1024 * 1024,
      }),
    );
    // Backoff alarm MUST NOT be crushed down to `clock + 50`!
    expect(alarms.scheduledAt).toBe(clock + 2_000);

    // Invalid R2 prefix & bad SHA rejected with zero deletion.
    mode = "bad_r2_prefix";
    expect((await wal.flushNow(ACME_ID)).flushed_batches).toBe(0);
    mode = "bad_sha";
    expect((await wal.flushNow(ACME_ID)).flushed_batches).toBe(0);

    // Verified commit loops across <=12 MiB chunks, draining BOTH batches cleanly and recording acked IDs!
    mode = "commit";
    clock += 500;
    const okReport = await wal.flushNow(ACME_ID);
    expect(okReport.flushed_batches).toBe(2);
    expect(okReport.pending_batches).toBe(0);
    expect(flushChunks).toEqual([1, 1]);
    expect(storage.rows.length).toBe(0);

    // Late retry of flushed batch-1 is deduplicated (same hash) or 409 (different hash).
    const lateDup = await wal.append(makeBatchReq("batch-1", { payload_sha256: SHA_A }));
    expect(lateDup.duplicate).toBe(true);
    expect(storage.rows.length).toBe(0);
  });

  it("P0-1: NEVER deletes or dead-letters acknowledged logs across 15+ consecutive transient 503s and enforces 503 backpressure when full", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    let clock = 1_700_000_000_000;
    let serviceUp = false;

    const flusher: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, _slug, batches) => {
        if (!serviceUp) {
          throw new Error("container wal-flush rejected HTTP 503: upstream restarting");
        }
        return {
          ack: {
            committed: true,
            segment_id: "seg-recovered",
            r2_key: `enclaves/${enclaveId}/segments/seg-recovered.seg`,
            sha256: VALID_SHA,
            acked_seqs: batches.map((b) => b.seq),
          },
        };
      },
    };

    const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
    wal.configure(ACME_ID, "acme", "hobby", {
      wal_flush_threshold_bytes: 512 * 1024,
      max_wal_bytes: 1024 * 1024,
    });

    await wal.append(makeBatchReq("durable-1", { byte_len: 500 * 1024, payload_sha256: SHA_A }));
    await wal.append(makeBatchReq("durable-2", { byte_len: 500 * 1024, payload_sha256: SHA_B }));

    const observedBackoffs: number[] = [];
    for (let attempt = 1; attempt <= 18; attempt++) {
      const report = await wal.flushNow(ACME_ID);
      expect(report.flushed_batches).toBe(0);
      expect(report.dead_lettered).toBeUndefined();
      expect(report.pending_batches).toBe(2);
      expect(storage.rows.length).toBe(2);
      expect(storage.deadLetters.length).toBe(0);
      expect(alarms.scheduledAt).not.toBeNull();
      observedBackoffs.push(alarms.scheduledAt! - clock);
      clock = alarms.scheduledAt!;
    }

    // Verify capped exponential backoff: min(60_000, 1_000 * 2^min(attempts, 6)).
    expect(observedBackoffs.slice(0, 8)).toEqual([
      2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000,
    ]);
    expect(observedBackoffs.every((b) => b <= 60_000)).toBe(true);

    // While WAL is full during ongoing outage, new ingest gets HTTP 503 backpressure (NOT log deletion!).
    await expect(
      wal.append(makeBatchReq("overflow-3", { byte_len: 100 * 1024, payload_sha256: VALID_SHA })),
    ).rejects.toBeInstanceOf(WalBackpressureError);
    expect(storage.rows.length).toBe(2);

    // Once container recovers, ALL acknowledged logs flush durably with zero loss!
    serviceUp = true;
    const recovered = await wal.flushNow(ACME_ID);
    expect(recovered.flushed_batches).toBe(2);
    expect(recovered.pending_batches).toBe(0);
    expect(storage.deadLetters.length).toBe(0);
  });

  it("P0-1 & P1-2: isolates single poison 400/409/413/422 batch among 40 healthy batches via binary split, preserves full payload in dead-letter, and replays it cleanly", async () => {
    for (const statusCode of [400, 409, 413, 422] as const) {
      expect(isPermanentBatchReject(statusCode)).toBe(true);
      const storage = new InMemoryWalStorage();
      const alarms = new MockAlarmScheduler();
      let clock = 1_700_000_000_000;
      let poisonFixed = false;
      const committedIds: string[] = [];
      let receivedSourceTypes = new Map<string, string | undefined>();

      const flusher: ContainerBatchFlusher = {
        flushToContainer: async (enclaveId, _slug, batches) => {
          if (!poisonFixed && batches.some((b) => b.batch_id === "batch-17")) {
            throw new WalPermanentRejectError(`permanent reject HTTP ${statusCode}`, statusCode);
          }
          for (const b of batches) {
            committedIds.push(b.batch_id);
            receivedSourceTypes.set(b.batch_id, b.source_type);
          }
          return {
            ack: {
              committed: true,
              segment_id: `seg-${statusCode}`,
              r2_key: `enclaves/${enclaveId}/segments/seg-${statusCode}.seg`,
              sha256: VALID_SHA,
              acked_seqs: batches.map((b) => b.seq),
            },
          };
        },
      };

      const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
      wal.configure(ACME_ID, "acme", "hobby");

      const poisonPayloadB64 = btoa('{"broken_schema":"poison-17"}\n');
      for (let i = 0; i < 40; i++) {
        const isPoison = i === 17;
        await wal.append(
          makeBatchReq(`batch-${i}`, {
            payload_b64: isPoison ? poisonPayloadB64 : btoa(`{"idx":${i}}\n`),
            payload_sha256: isPoison ? SHA_B : SHA_A,
            content_encoding: isPoison ? "gzip" : "identity",
            source_type: isPoison ? "okta:system" : "aws:cloudtrail",
            byte_len: 512,
          }),
        );
      }

      const report = await wal.flushNow(ACME_ID);
      expect(report.flushed_batches).toBe(39);
      expect(report.dead_lettered).toBe(1);
      expect(report.pending_batches).toBe(0);
      expect(committedIds.length).toBe(39);
      expect(committedIds).not.toContain("batch-17");

      // Dead-letter preserves FULL payload + metadata + status code!
      expect(storage.deadLetters.length).toBe(1);
      expect(storage.deadLetters[0]).toMatchObject({
        batch_id: "batch-17",
        payload_base64: poisonPayloadB64,
        endpoint: "/v1/direct-ocsf",
        content_type: "application/x-ndjson",
        content_encoding: "gzip",
        source_type: "okta:system",
        error_status: statusCode,
        dead_lettered_at_ms: clock,
      });

      // Status snapshot exposes dead_letter_count for alerting.
      const st = wal.status(ACME_ID);
      expect(st.dead_letter_count).toBe(1);
      expect(st.dead_letter_batches).toBe(1);

      const listed = wal.listDeadLetters(ACME_ID);
      expect(listed.count).toBe(1);
      expect(listed.items[0]).toMatchObject({
        batch_id: "batch-17",
        error_status: statusCode,
        source_type: "okta:system",
        has_payload: true,
      });

      // Replay re-enqueues the dead-lettered batch into wal_batches and schedules an immediate flush!
      const replay = await wal.replayDeadLetters(ACME_ID);
      expect(replay).toMatchObject({
        replayed: 1,
        batch_ids: ["batch-17"],
        remaining_dead_letter: 0,
        pending_batches: 1,
      });
      expect(alarms.scheduledAt).toBe(clock + 50);

      // Once downstream parser fix deploys, replayed batch flushes with exact original payload & source_type!
      poisonFixed = true;
      const replayedFlush = await wal.flushNow(ACME_ID);
      expect(replayedFlush.flushed_batches).toBe(1);
      expect(replayedFlush.pending_batches).toBe(0);
      expect(committedIds).toContain("batch-17");
      expect(receivedSourceTypes.get("batch-17")).toBe("okta:system");
    }
  });

  it("P1-1: flushes 17 x 1 MiB batches in <=12 MiB raw chunks (<20 MiB base64 JSON) and binary-splits on unexpected 413 without dead-lettering healthy batches", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    const sentRawSizes: number[] = [];
    const sentJsonSizes: number[] = [];
    const oneMiB = 1024 * 1024;
    // Construct realistic ~1 MiB base64 string (length = ceil(1 MiB / 3) * 4 = 1,398,104 bytes)
    const oneMiBB64 = "A".repeat(Math.ceil(oneMiB / 3) * 4);

    const flusher: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, slug, batches) => {
        const rawSum = batches.reduce((s, b) => s + b.byte_len, 0);
        const jsonLen = JSON.stringify({ enclave_id: enclaveId, slug, batches }).length;
        sentRawSizes.push(rawSum);
        sentJsonSizes.push(jsonLen);
        return {
          ack: {
            committed: true,
            segment_id: `seg-${sentRawSizes.length}`,
            r2_key: `enclaves/${enclaveId}/segments/seg-${sentRawSizes.length}.seg`,
            sha256: VALID_SHA,
            acked_seqs: batches.map((b) => b.seq),
          },
        };
      },
    };

    const wal = new EnclaveWalEngine(storage, flusher, alarms);
    wal.configure(ACME_ID, "acme", "hobby", { max_wal_bytes: 64 * 1024 * 1024 });

    for (let i = 0; i < 17; i++) {
      await wal.append(
        makeBatchReq(`big-${i}`, {
          byte_len: oneMiB,
          payload_b64: oneMiBB64,
        }),
      );
    }

    const report = await wal.flushNow(ACME_ID);
    expect(report.flushed_batches).toBe(17);
    expect(report.pending_batches).toBe(0);
    expect(sentRawSizes).toEqual([12 * oneMiB, 5 * oneMiB]);
    expect(sentRawSizes.every((s) => s <= MAX_FLUSH_RAW_BYTES)).toBe(true);
    expect(sentJsonSizes.every((s) => s < 20 * 1024 * 1024)).toBe(true);

    // Unexpected 413 on a multi-batch group (e.g., proxy enforcing 4 MiB body cap) binary-splits cleanly!
    const storage413 = new InMemoryWalStorage();
    const alarms413 = new MockAlarmScheduler();
    const committed413: string[] = [];
    const flusher413: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, _slug, batches) => {
        if (batches.length > 4) {
          throw new WalPermanentRejectError("request entity too large", 413);
        }
        committed413.push(...batches.map((b) => b.batch_id));
        return {
          ack: {
            committed: true,
            segment_id: "seg-split",
            r2_key: `enclaves/${enclaveId}/segments/seg-split.seg`,
            sha256: VALID_SHA,
            acked_seqs: batches.map((b) => b.seq),
          },
        };
      },
    };
    const wal413 = new EnclaveWalEngine(storage413, flusher413, alarms413);
    wal413.configure(ACME_ID, "acme", "hobby", { max_wal_bytes: 64 * 1024 * 1024 });
    for (let i = 0; i < 8; i++) {
      await wal413.append(makeBatchReq(`split-${i}`, { byte_len: oneMiB, payload_b64: "e30=" }));
    }
    const splitReport = await wal413.flushNow(ACME_ID);
    expect(splitReport.flushed_batches).toBe(8);
    expect(splitReport.dead_lettered).toBeUndefined();
    expect(storage413.deadLetters.length).toBe(0);
    expect(committed413.length).toBe(8);
  });

  it("P1-3: admits oversized single 200-event batch on Hobby (30 EPS, 150 burst) when bucket is full and paces follow-up via token debt", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    let clock = 1_700_000_000_000;
    const flusher: ContainerBatchFlusher = {
      flushToContainer: async () => {
        throw new Error("not flushing");
      },
    };

    const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
    wal.configure(ACME_ID, "acme", "hobby", undefined, {
      eps_cap: 30, // burst = 5 * 30 = 150 events
      bytes_per_sec_cap: 100_000, // burst = 5 * 100_000 = 500_000 bytes
    });

    // Bucket is full (150 >= 150): 200-event single collector batch is ADMITTED, incurring -50 debt!
    const ok200 = await wal.append(makeBatchReq("hobby-200", { event_count: 200, byte_len: 10_000 }));
    expect(ok200.accepted).toBe(true);

    // Immediate follow-up (10 events) at t=0 is rejected 429 with accurate Retry-After (deficit 60 / 30 = 2s)!
    try {
      await wal.append(makeBatchReq("hobby-followup", { event_count: 10, byte_len: 1_000 }));
      expect.unreachable("should have rate-limited immediate follow-up during token debt");
    } catch (err) {
      expect(err).toBeInstanceOf(WalRateLimitError);
      expect((err as WalRateLimitError).retryAfterSecs).toBe(2);
    }

    // After 2 seconds (+60 tokens -> tokens = +10), 10-event follow-up succeeds!
    clock += 2_000;
    const okFollow = await wal.append(makeBatchReq("hobby-followup", { event_count: 10, byte_len: 1_000 }));
    expect(okFollow.accepted).toBe(true);

    // Let bucket refill completely (+10s) and verify byte-bucket debt admission too!
    clock += 10_000;
    const okBigBytes = await wal.append(
      makeBatchReq("hobby-700k-bytes", { event_count: 5, byte_len: 700_000 }),
    );
    expect(okBigBytes.accepted).toBe(true);

    // Immediate byte follow-up (100_000 bytes) rejected with Retry-After = ceil((100k - (-200k)) / 100k) = 3s!
    try {
      await wal.append(makeBatchReq("hobby-byte-followup", { event_count: 1, byte_len: 100_000 }));
      expect.unreachable("should have rate-limited byte debt follow-up");
    } catch (err) {
      expect(err).toBeInstanceOf(WalRateLimitError);
      expect((err as WalRateLimitError).retryAfterSecs).toBe(3);
    }
  });

  it("P2-2 & Non-blocking P2 #3: steady traffic over threshold NEVER postpones an earlier alarm, and batch trigger is raised to 512", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    let clock = 1_700_000_000_000;
    const flusher: ContainerBatchFlusher = {
      flushToContainer: async () => {
        throw new Error("not flushing");
      },
    };

    const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
    wal.configure(ACME_ID, "acme", "hobby", {
      wal_flush_interval_secs: 300,
      wal_flush_threshold_bytes: 1024 * 1024, // 1 MiB
      max_wal_bytes: 64 * 1024 * 1024,
    });

    // 100 small trickle batches (< 512 trigger, < 1 MiB threshold) MUST NOT trigger early flush!
    expect(BATCH_COUNT_FLUSH_TRIGGER).toBe(512);
    for (let i = 0; i < 100; i++) {
      clock += 1_000;
      const r = await wal.append(makeBatchReq(`trickle-${i}`, { byte_len: 512 }));
      expect(r.flush_triggered).toBe(false);
    }
    // Alarm stays pinned to the VERY FIRST batch's 5m deadline (never pushed forward)!
    const firstBatchDeadline = 1_700_000_001_000 + 300_000;
    expect(alarms.scheduledAt).toBe(firstBatchDeadline);
    expect(alarms.setAlarmCalls).toBe(1);

    // Now cross threshold with a 1 MiB batch -> alarm pulls EARLIER to `clock + 50`!
    clock += 1_000;
    const thresholdTime = clock;
    const rCross = await wal.append(makeBatchReq("cross-threshold", { byte_len: 1024 * 1024 }));
    expect(rCross.flush_triggered).toBe(true);
    expect(alarms.scheduledAt).toBe(thresholdTime + 50);
    expect(alarms.setAlarmCalls).toBe(2);

    // Continuous steady traffic arriving every 10ms over threshold MUST NOT postpone `thresholdTime + 50`!
    for (let i = 0; i < 5; i++) {
      clock += 10;
      await wal.append(makeBatchReq(`steady-${i}`, { byte_len: 200 * 1024 }));
    }
    expect(alarms.scheduledAt).toBe(thresholdTime + 50);
    expect(alarms.setAlarmCalls).toBe(2);
  });

  it("Non-blocking P2 #5: rejects incomplete/fabricated commit receipts (committed:false, omitted committed, missing segment_id/r2_key/sha256) without deleting WAL rows", async () => {
    const badRawAcks: Array<Record<string, unknown>> = [
      // Omitted `committed` (MUST NOT default to true!)
      {
        segment_id: "seg-1",
        r2_key: `enclaves/${ACME_ID}/segments/seg-1.seg`,
        sha256: VALID_SHA,
        acked_seqs: [1],
      },
      // Explicit `committed: false`
      {
        committed: false,
        segment_id: "seg-1",
        r2_key: `enclaves/${ACME_ID}/segments/seg-1.seg`,
        sha256: VALID_SHA,
        acked_seqs: [1],
      },
      // Missing `segment_id` (MUST NOT invent `seg-${Date.now()}`!)
      {
        committed: true,
        r2_key: `enclaves/${ACME_ID}/segments/seg-1.seg`,
        sha256: VALID_SHA,
        acked_seqs: [1],
      },
      // Empty `r2_key`
      {
        committed: true,
        segment_id: "seg-1",
        r2_key: "",
        sha256: VALID_SHA,
        acked_seqs: [1],
      },
      // Missing `sha256`
      {
        committed: true,
        segment_id: "seg-1",
        r2_key: `enclaves/${ACME_ID}/segments/seg-1.seg`,
        sha256: "",
        acked_seqs: [1],
      },
    ];

    for (const raw of badRawAcks) {
      const storage = new InMemoryWalStorage();
      const alarms = new MockAlarmScheduler();
      const parsed = parseContainerCommitAck(raw);
      const flusher: ContainerBatchFlusher = {
        flushToContainer: async () => ({ ack: parsed }),
      };
      const wal = new EnclaveWalEngine(storage, flusher, alarms);
      wal.configure(ACME_ID, "acme", "hobby");
      await wal.append(makeBatchReq("receipt-test"));

      const report = await wal.flushNow(ACME_ID);
      expect(report.flushed_batches).toBe(0);
      expect(report.pending_batches).toBe(1);
      expect(report.error).toContain("unverified container commit ack");
      expect(storage.rows.length).toBe(1);
      expect(storage.deadLetters.length).toBe(0);
    }
  });

  it("EnclaveWalDO exposes authenticated /__internal/stats, /__internal/dead-letter, /__internal/dead-letter/replay and forwards source_type", async () => {
    const { sql } = makeFakeWalDoSql();
    let scheduledAlarm: number | null = null;
    const flushedEnvelopes: Array<{ enclave_id: string; batches: WalFlushBatchItem[] }> = [];
    let rejectPoison = true;

    const fakeContainerNs = {
      idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
      get: () =>
        ({
          fetch: async (_input: RequestInfo | URL, init?: RequestInit) => {
            const body = JSON.parse(String(init?.body ?? "{}")) as {
              enclave_id: string;
              batches: WalFlushBatchItem[];
            };
            flushedEnvelopes.push(body);
            if (rejectPoison && body.batches.some((b) => b.batch_id === "do-poison")) {
              return Response.json({ error: "bad payload" }, { status: 400 });
            }
            return Response.json({
              committed: true,
              segment_id: "seg-do-1",
              r2_key: `enclaves/${ACME_ID}/segments/seg-do-1.seg`,
              sha256: VALID_SHA,
              acked_seqs: body.batches.map((b) => b.seq),
            });
          },
        }) as DurableObjectStub,
    } as unknown as DurableObjectNamespace;

    const ctx = {
      storage: {
        sql,
        getAlarm: async () => scheduledAlarm,
        setAlarm: async (ms: number) => {
          scheduledAlarm = ms;
        },
        deleteAlarm: async () => {
          scheduledAlarm = null;
        },
      },
    } as unknown as DurableObjectState;

    const env = {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      ENCLAVE_CONTAINER: fakeContainerNs,
    } as unknown as CloudflareWorkerEnv;

    const walDo = new EnclaveWalDO(ctx, env);
    const authHeaders = {
      "content-type": "application/json",
      [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
      "x-nano-enclave-id": ACME_ID,
    };

    // Unauthenticated call to /__internal/dead-letter MUST return 403!
    const unauth = await walDo.fetch(new Request("https://wal.internal/__internal/dead-letter"));
    expect(unauth.status).toBe(403);

    // Configure WAL DO
    expect(
      (
        await walDo.fetch(
          new Request("https://wal.internal/configure", {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ enclave_id: ACME_ID, slug: "acme", plan_tier: "hobby" }),
          }),
        )
      ).status,
    ).toBe(200);

    // Append 1 healthy + 1 poison batch carrying x-nano-source-type header!
    await walDo.fetch(
      new Request("https://wal.internal/append", {
        method: "POST",
        headers: { ...authHeaders, "x-nano-source-type": "aws:cloudtrail" },
        body: JSON.stringify(makeBatchReq("do-healthy", { source_type: undefined })),
      }),
    );
    await walDo.fetch(
      new Request("https://wal.internal/append", {
        method: "POST",
        headers: { ...authHeaders, "x-nano-source-type": "splunk:hec:pan" },
        body: JSON.stringify(
          makeBatchReq("do-poison", { source_type: undefined, payload_sha256: SHA_B }),
        ),
      }),
    );

    // Flush isolates do-poison into dead-letter and commits do-healthy with source_type intact!
    const flushResp = await walDo.fetch(
      new Request("https://wal.internal/flush", { method: "POST", headers: authHeaders }),
    );
    expect(flushResp.status).toBe(200);
    expect(await flushResp.json()).toMatchObject({ flushed_batches: 1, dead_lettered: 1 });

    // GET /__internal/stats includes dead_letter_count!
    const statsResp = await walDo.fetch(
      new Request("https://wal.internal/__internal/stats", { headers: authHeaders }),
    );
    expect(statsResp.status).toBe(200);
    expect(await statsResp.json()).toMatchObject({ dead_letter_count: 1, dead_letter_batches: 1 });

    // GET /__internal/dead-letter lists preserved metadata + count!
    const dlqResp = await walDo.fetch(
      new Request("https://wal.internal/__internal/dead-letter", { headers: authHeaders }),
    );
    expect(dlqResp.status).toBe(200);
    const dlqBody = (await dlqResp.json()) as {
      count: number;
      dead_letter_count: number;
      items: Array<{ batch_id: string; source_type: string; error_status: number; has_payload: boolean }>;
    };
    expect(dlqBody.count).toBe(1);
    expect(dlqBody.items[0]).toMatchObject({
      batch_id: "do-poison",
      source_type: "splunk:hec:pan",
      error_status: 400,
      has_payload: true,
    });

    // POST /__internal/dead-letter/replay re-enqueues and schedules flush alarm!
    const replayResp = await walDo.fetch(
      new Request("https://wal.internal/__internal/dead-letter/replay", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      }),
    );
    expect(replayResp.status).toBe(200);
    expect(await replayResp.json()).toMatchObject({
      replayed: 1,
      batch_ids: ["do-poison"],
      remaining_dead_letter: 0,
      pending_batches: 1,
    });
    expect(scheduledAlarm).not.toBeNull();

    // Subsequent flush commits replayed batch with source_type preserved!
    rejectPoison = false;
    const replayFlush = await walDo.fetch(
      new Request("https://wal.internal/flush", { method: "POST", headers: authHeaders }),
    );
    expect(replayFlush.status).toBe(200);
    const lastEnvelope = flushedEnvelopes[flushedEnvelopes.length - 1]!;
    expect(lastEnvelope.batches[0]).toMatchObject({
      batch_id: "do-poison",
      source_type: "splunk:hec:pan",
    });
  });

  it("blocks cross-enclave access, enforces maxWalBytes backpressure, and shreds completely", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    const flusher: ContainerBatchFlusher = {
      flushToContainer: async () => {
        throw new Error("should not flush");
      },
    };
    const wal = new EnclaveWalEngine(storage, flusher, alarms);
    wal.configure(ACME_ID, "acme", "hobby", {
      wal_flush_threshold_bytes: 512 * 1024,
      max_wal_bytes: 1024 * 1024,
    });

    await expect(
      wal.append(makeBatchReq("cross-1", { enclave_id: GLOBEX_ID, slug: "globex" })),
    ).rejects.toThrow("cross-enclave");

    await expect(
      wal.append(makeBatchReq("huge-1", { byte_len: 2 * 1024 * 1024 })),
    ).rejects.toBeInstanceOf(WalBackpressureError);

    const shredRes = await wal.shred(ACME_ID);
    expect(shredRes).toEqual({ shredded: true, deleted_batches: 0 });
  });

  it("DurableObjectSqlWalAdapter cleanly forward-migrates legacy wal_batches & wal_dead_letter tables via ALTER TABLE", () => {
    const executedSql: string[] = [];
    const legacySql = {
      exec: (query: string) => {
        const normalized = query.replace(/\s+/g, " ").trim();
        executedSql.push(normalized);
        if (normalized === "PRAGMA table_info(wal_batches)") {
          return { toArray: () => [{ name: "seq" }, { name: "batch_id" }, { name: "payload_b64" }] };
        }
        if (normalized === "PRAGMA table_info(wal_dead_letter)") {
          return {
            toArray: () => [
              { name: "id" },
              { name: "seq" },
              { name: "batch_id" },
              { name: "endpoint" },
              { name: "byte_len" },
              { name: "payload_sha256" },
              { name: "attempts" },
              { name: "reason" },
              { name: "failed_at_ms" },
            ],
          };
        }
        return { toArray: () => [] };
      },
    } as unknown as SqlStorage;

    const adapter = new DurableObjectSqlWalAdapter(legacySql);
    adapter.initSchema();

    expect(executedSql).toContain("ALTER TABLE wal_batches ADD COLUMN source_type TEXT");
    expect(executedSql).toContain(
      "ALTER TABLE wal_dead_letter ADD COLUMN payload_base64 TEXT NOT NULL DEFAULT ''",
    );
    expect(executedSql).toContain(
      "ALTER TABLE wal_dead_letter ADD COLUMN content_type TEXT NOT NULL DEFAULT 'application/x-ndjson'",
    );
    expect(executedSql).toContain(
      "ALTER TABLE wal_dead_letter ADD COLUMN content_encoding TEXT NOT NULL DEFAULT 'identity'",
    );
    expect(executedSql).toContain("ALTER TABLE wal_dead_letter ADD COLUMN source_type TEXT");
    expect(executedSql).toContain("ALTER TABLE wal_dead_letter ADD COLUMN error_status INTEGER");
    expect(executedSql).toContain(
      "ALTER TABLE wal_dead_letter ADD COLUMN dead_lettered_at_ms INTEGER NOT NULL DEFAULT 0",
    );
  });

  it("uses 5s fast-flush while container is awake, drains buffered logs immediately on wake, and reverts to tier sleep interval on sleep/expiry", async () => {
    const storage = new InMemoryWalStorage();
    const alarms = new MockAlarmScheduler();
    let clock = 1_700_000_000_000;
    const flusher: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, _slug, batches) => ({
        ack: {
          committed: true,
          segment_id: "seg-fast",
          r2_key: `enclaves/${enclaveId}/segments/seg-fast.seg`,
          sha256: VALID_SHA,
          acked_seqs: batches.map((b) => b.seq),
        },
      }),
    };
    const wal = new EnclaveWalEngine(storage, flusher, alarms, () => clock);
    wal.configure(ACME_ID, "acme", "hobby", {
      scale_to_zero: true,
      sleep_after_secs: 300,
      keep_alive: false,
      wal_flush_interval_secs: 300,
      wal_flush_threshold_bytes: 16 * 1024 * 1024,
      max_wal_bytes: 64 * 1024 * 1024,
    });

    // 1. While sleeping, Hobby tier schedules 300s flush alarm.
    await wal.append(makeBatchReq("asleep-1"));
    expect(alarms.scheduledAt).toBe(clock + 300_000);
    expect(wal.status(ACME_ID)).toMatchObject({
      container_awake: false,
      container_awake_until_ms: null,
      effective_flush_interval_secs: 300,
    });

    // 2. When container wakes with buffered logs, WAL pulls alarm forward to +50ms (immediate drain).
    clock += 10_000;
    const wakeState = await wal.setContainerAwakeState(ACME_ID, true, clock + 300_000, true);
    expect(wakeState).toMatchObject({
      container_awake: true,
      effective_flush_interval_secs: 5,
      flush_scheduled: true,
    });
    expect(alarms.scheduledAt).toBe(clock + 50);

    // Flush clears pending batch and clears alarm.
    const flushed = await wal.flushNow(ACME_ID);
    expect(flushed.flushed_batches).toBe(1);
    expect(alarms.scheduledAt).toBeNull();

    // 3. Subsequent trickle ingest while awake schedules 5s fast-flush (NOT 300s!).
    clock += 2_000;
    await wal.append(makeBatchReq("awake-1"));
    expect(alarms.scheduledAt).toBe(clock + 5_000);
    expect(wal.status(ACME_ID)).toMatchObject({
      container_awake: true,
      effective_flush_interval_secs: 5,
    });

    // 4. Explicit sleep clears awake lease immediately -> next append uses 300s again.
    await wal.flushNow(ACME_ID);
    const sleepState = await wal.setContainerAwakeState(ACME_ID, false, 0, false);
    expect(sleepState).toMatchObject({
      container_awake: false,
      container_awake_until_ms: null,
      effective_flush_interval_secs: 300,
    });
    clock += 1_000;
    await wal.append(makeBatchReq("asleep-2"));
    expect(alarms.scheduledAt).toBe(clock + 300_000);

    // 5. Even if sleep notification is missed, awake lease self-expires cleanly.
    await wal.flushNow(ACME_ID);
    await wal.setContainerAwakeState(ACME_ID, true, clock + 60_000, false);
    clock += 61_000;
    await wal.append(makeBatchReq("expired-1"));
    expect(alarms.scheduledAt).toBe(clock + 300_000);
    expect(wal.status(ACME_ID).container_awake).toBe(false);
  });
});

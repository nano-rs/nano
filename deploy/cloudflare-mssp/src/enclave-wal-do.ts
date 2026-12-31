import { DurableObject } from "cloudflare:workers";
import {
  INTERNAL_DO_SECRET_HEADER,
  extractSourceType,
  verifyInternalDoSecret,
} from "./auth.js";
import { getRegionalDoStub } from "./do-placement.js";
import {
  EnclaveWalEngine,
  MAX_FLUSH_ENCODED_BYTES,
  WalBackpressureError,
  WalIdempotencyConflictError,
  WalInvalidInputError,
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
} from "./enclave-wal-core.js";
import type {
  CloudflareWorkerEnv,
  ContainerInstanceType,
  EnclaveSleepPolicy,
  WalAppendRequest,
} from "./types.js";

const WAL_FLUSH_FETCH_TIMEOUT_MS = 45_000;
const MAX_ACKED_ID_ROWS = 10_000;
const MAX_DEAD_LETTER_ROWS = 1_000;

function resolveContainerNamespace(
  env: CloudflareWorkerEnv,
  instanceType?: ContainerInstanceType,
): DurableObjectNamespace {
  switch (instanceType) {
    case "standard-1":
      return env.ENCLAVE_CONTAINER_STD1 ?? env.ENCLAVE_CONTAINER;
    case "standard-2":
      return env.ENCLAVE_CONTAINER_STD2 ?? env.ENCLAVE_CONTAINER;
    case "standard-3":
      return env.ENCLAVE_CONTAINER_STD3 ?? env.ENCLAVE_CONTAINER;
    case "standard-4":
      return env.ENCLAVE_CONTAINER_STD4 ?? env.ENCLAVE_CONTAINER;
    default:
      return env.ENCLAVE_CONTAINER;
  }
}

export class DurableObjectSqlWalAdapter implements WalStorageAdapter {
  constructor(private readonly sql: SqlStorage) {}

  private ensureColumns(table: string, columns: Array<{ name: string; ddl: string }>): void {
    const existing = new Set<string>();
    try {
      const info = this.sql.exec<{ name: string }>(`PRAGMA table_info(${table})`).toArray();
      for (const col of info) {
        if (col.name) existing.add(String(col.name));
      }
    } catch {
      // Fallback to guarded ALTER TABLE below.
    }
    for (const col of columns) {
      if (existing.has(col.name)) continue;
      try {
        this.sql.exec(`ALTER TABLE ${table} ADD COLUMN ${col.name} ${col.ddl}`);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (!/duplicate column/i.test(msg)) throw err;
      }
    }
  }

  initSchema(): void {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS wal_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS wal_batches (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_id TEXT UNIQUE NOT NULL,
        endpoint TEXT NOT NULL,
        content_type TEXT NOT NULL,
        content_encoding TEXT NOT NULL,
        source_type TEXT,
        event_count INTEGER NOT NULL,
        byte_len INTEGER NOT NULL,
        payload_sha256 TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        payload_b64 TEXT NOT NULL,
        auth_json TEXT
      );
      CREATE TABLE IF NOT EXISTS wal_acked_ids (
        batch_id TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        acked_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_wal_acked_ids_time ON wal_acked_ids (acked_at_ms ASC);
      CREATE TABLE IF NOT EXISTS wal_dead_letter (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        seq INTEGER NOT NULL,
        batch_id TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        content_type TEXT NOT NULL DEFAULT 'application/x-ndjson',
        content_encoding TEXT NOT NULL DEFAULT 'identity',
        source_type TEXT,
        event_count INTEGER NOT NULL DEFAULT 1,
        byte_len INTEGER NOT NULL,
        payload_base64 TEXT NOT NULL DEFAULT '',
        payload_sha256 TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        error_status INTEGER,
        reason TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        failed_at_ms INTEGER NOT NULL DEFAULT 0,
        dead_lettered_at_ms INTEGER NOT NULL DEFAULT 0,
        auth_json TEXT
      );
    `);

    // Forward-migrate existing Durable Object SQLite tables created on earlier schema revisions.
    this.ensureColumns("wal_batches", [
      { name: "source_type", ddl: "TEXT" },
      { name: "auth_json", ddl: "TEXT" },
    ]);
    this.ensureColumns("wal_dead_letter", [
      { name: "payload_base64", ddl: "TEXT NOT NULL DEFAULT ''" },
      { name: "content_type", ddl: "TEXT NOT NULL DEFAULT 'application/x-ndjson'" },
      { name: "content_encoding", ddl: "TEXT NOT NULL DEFAULT 'identity'" },
      { name: "source_type", ddl: "TEXT" },
      { name: "event_count", ddl: "INTEGER NOT NULL DEFAULT 1" },
      { name: "error_status", ddl: "INTEGER" },
      { name: "created_at_ms", ddl: "INTEGER NOT NULL DEFAULT 0" },
      { name: "dead_lettered_at_ms", ddl: "INTEGER NOT NULL DEFAULT 0" },
      { name: "auth_json", ddl: "TEXT" },
    ]);
  }

  getMeta(key: string): string | null {
    const rows = this.sql
      .exec<{ value: string }>("SELECT value FROM wal_meta WHERE key = ? LIMIT 1", key)
      .toArray();
    return rows.length > 0 ? rows[0]!.value : null;
  }

  setMeta(key: string, value: string): void {
    this.sql.exec(
      `INSERT INTO wal_meta (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      key,
      value,
    );
  }

  getBatchById(batchId: string): { seq: number; payload_sha256: string } | null {
    const rows = this.sql
      .exec<{ seq: number; payload_sha256: string }>(
        "SELECT seq, payload_sha256 FROM wal_batches WHERE batch_id = ? LIMIT 1",
        batchId,
      )
      .toArray();
    return rows.length > 0 ? rows[0]! : null;
  }

  getAckedBatchById(batchId: string): WalAckedIdRecord | null {
    const rows = this.sql
      .exec<{ batch_id: string; payload_sha256: string; acked_at_ms: number }>(
        "SELECT batch_id, payload_sha256, acked_at_ms FROM wal_acked_ids WHERE batch_id = ? LIMIT 1",
        batchId,
      )
      .toArray();
    return rows.length > 0 ? rows[0]! : null;
  }

  recordAckedBatchIds(records: WalAckedIdRecord[], maxAgeMs: number, nowMs: number): void {
    for (const r of records) {
      this.sql.exec(
        `INSERT INTO wal_acked_ids (batch_id, payload_sha256, acked_at_ms) VALUES (?, ?, ?)
         ON CONFLICT(batch_id) DO UPDATE SET payload_sha256 = excluded.payload_sha256, acked_at_ms = excluded.acked_at_ms`,
        r.batch_id,
        r.payload_sha256,
        r.acked_at_ms,
      );
    }
    const cutoff = nowMs - maxAgeMs;
    this.sql.exec("DELETE FROM wal_acked_ids WHERE acked_at_ms < ?", cutoff);
    this.sql.exec(
      `DELETE FROM wal_acked_ids WHERE batch_id IN (
         SELECT batch_id FROM wal_acked_ids ORDER BY acked_at_ms DESC LIMIT -1 OFFSET ?
       )`,
      MAX_ACKED_ID_ROWS,
    );
  }

  insertBatch(req: WalAppendRequest, createdAtMs: number): number {
    this.sql.exec(
      `INSERT INTO wal_batches (
         batch_id, endpoint, content_type, content_encoding, source_type,
         event_count, byte_len, payload_sha256, created_at_ms, payload_b64, auth_json
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      req.batch_id,
      req.endpoint,
      req.content_type,
      req.content_encoding,
      req.source_type ?? null,
      req.event_count,
      req.byte_len,
      req.payload_sha256,
      createdAtMs,
      req.payload_b64,
      req.auth ? JSON.stringify(req.auth) : null,
    );
    const rows = this.sql
      .exec<{ seq: number }>("SELECT seq FROM wal_batches WHERE batch_id = ? LIMIT 1", req.batch_id)
      .toArray();
    return rows[0]!.seq;
  }

  pendingTotals(): { count: number; bytes: number } {
    const rows = this.sql
      .exec<{ cnt: number; total_bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_len), 0) AS total_bytes FROM wal_batches",
      )
      .toArray();
    const row = rows[0];
    return {
      count: Number(row?.cnt ?? 0),
      bytes: Number(row?.total_bytes ?? 0),
    };
  }

  deadLetterCount(): number {
    const rows = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM wal_dead_letter")
      .toArray();
    return Number(rows[0]?.cnt ?? 0);
  }

  /**
   * Two-phase bounded memory & encoded-envelope selection:
   * 1) Fetch only lightweight `(seq, byte_len)` metadata for candidate rows.
   * 2) Select the prefix fitting strictly inside BOTH `maxRawBytes` (12 MiB) AND
   *    `maxEncodedBytes` (17 MiB base64+JSON envelope budget), always admitting at least 1 row.
   * 3) Load full payloads ONLY for those chosen `seq` IDs so large backlogs never OOM
   *    the Durable Object isolate's 128 MiB memory budget or exceed nano-spool's 20 MiB body limit.
   */
  listPendingBatches(
    maxBatches: number,
    maxRawBytes: number,
    maxEncodedBytes: number = MAX_FLUSH_ENCODED_BYTES,
  ): WalBatchRow[] {
    const metaRows = this.sql
      .exec<{ seq: number; byte_len: number }>(
        "SELECT seq, byte_len FROM wal_batches ORDER BY seq ASC LIMIT ?",
        maxBatches,
      )
      .toArray();
    if (metaRows.length === 0) return [];

    const chosenSeqs: number[] = [];
    let runningRawBytes = 0;
    let runningEncodedBytes = 0;
    for (const meta of metaRows) {
      const byteLen = Number(meta.byte_len);
      const encodedBytes = estimateEncodedBatchBytes(byteLen);
      if (
        chosenSeqs.length > 0 &&
        (runningRawBytes + byteLen > maxRawBytes ||
          runningEncodedBytes + encodedBytes > maxEncodedBytes)
      ) {
        break;
      }
      chosenSeqs.push(Number(meta.seq));
      runningRawBytes += byteLen;
      runningEncodedBytes += encodedBytes;
    }

    const selected: WalBatchRow[] = [];
    for (const seq of chosenSeqs) {
      const fullRows = this.sql
        .exec<Record<string, SqlStorageValue>>(
          `SELECT seq, batch_id, endpoint, content_type, content_encoding, source_type,
                  event_count, byte_len, payload_sha256, created_at_ms, attempts, last_error, payload_b64,
                  auth_json
           FROM wal_batches
           WHERE seq = ?
           LIMIT 1`,
          seq,
        )
        .toArray();
      const row = fullRows[0];
      if (!row) continue;
      selected.push({
        seq: Number(row.seq),
        batch_id: String(row.batch_id),
        endpoint: String(row.endpoint),
        content_type: String(row.content_type),
        content_encoding: String(row.content_encoding),
        source_type:
          row.source_type === null || row.source_type === undefined ? null : String(row.source_type),
        event_count: Number(row.event_count),
        byte_len: Number(row.byte_len),
        payload_sha256: String(row.payload_sha256 ?? ""),
        created_at_ms: Number(row.created_at_ms),
        attempts: Number(row.attempts),
        last_error: row.last_error === null ? null : String(row.last_error),
        payload_b64: String(row.payload_b64),
        auth_json: row.auth_json === null || row.auth_json === undefined ? null : String(row.auth_json),
      });
    }
    return selected;
  }

  deleteBatchesBySeqs(seqs: number[]): number {
    let deleted = 0;
    for (const seq of seqs) {
      this.sql.exec("DELETE FROM wal_batches WHERE seq = ?", seq);
      deleted++;
    }
    return deleted;
  }

  markBatchAttemptFailure(seqs: number[], errMsg: string): void {
    const clipped = errMsg.slice(0, 512);
    for (const seq of seqs) {
      this.sql.exec(
        "UPDATE wal_batches SET attempts = attempts + 1, last_error = ? WHERE seq = ?",
        clipped,
        seq,
      );
    }
  }

  moveBatchesToDeadLetter(
    rows: WalBatchRow[],
    reason: string,
    errorStatus: number | null,
    deadLetteredAtMs: number,
  ): number {
    const clipped = reason.slice(0, 512);
    let moved = 0;
    for (const r of rows) {
      this.sql.exec(
        `INSERT INTO wal_dead_letter (
           seq, batch_id, endpoint, content_type, content_encoding, source_type,
           event_count, byte_len, payload_base64, payload_sha256, attempts,
           error_status, reason, created_at_ms, failed_at_ms, dead_lettered_at_ms, auth_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        r.seq,
        r.batch_id,
        r.endpoint,
        r.content_type,
        r.content_encoding,
        r.source_type ?? null,
        r.event_count,
        r.byte_len,
        r.payload_b64,
        r.payload_sha256,
        r.attempts + 1,
        errorStatus,
        clipped,
        r.created_at_ms,
        deadLetteredAtMs,
        deadLetteredAtMs,
        r.auth_json,
      );
      this.sql.exec("DELETE FROM wal_batches WHERE seq = ?", r.seq);
      moved++;
    }
    this.sql.exec(
      `DELETE FROM wal_dead_letter WHERE id IN (
         SELECT id FROM wal_dead_letter ORDER BY id DESC LIMIT -1 OFFSET ?
       )`,
      MAX_DEAD_LETTER_ROWS,
    );
    return moved;
  }

  listDeadLetters(limit = 100): WalDeadLetterRow[] {
    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        `SELECT id, seq, batch_id, endpoint, content_type, content_encoding, source_type,
                event_count, byte_len, payload_base64, payload_sha256, attempts,
                error_status, reason, created_at_ms, failed_at_ms, dead_lettered_at_ms,
                auth_json
         FROM wal_dead_letter
         ORDER BY id DESC
         LIMIT ?`,
        limit,
      )
      .toArray();
    return rows.map((row) => ({
      id: Number(row.id),
      seq: Number(row.seq),
      batch_id: String(row.batch_id),
      endpoint: String(row.endpoint),
      content_type: String(row.content_type ?? "application/x-ndjson"),
      content_encoding: String(row.content_encoding ?? "identity"),
      source_type:
        row.source_type === null || row.source_type === undefined ? null : String(row.source_type),
      event_count: Number(row.event_count ?? 1),
      byte_len: Number(row.byte_len),
      payload_base64: String(row.payload_base64 ?? ""),
      payload_sha256: String(row.payload_sha256 ?? ""),
      attempts: Number(row.attempts ?? 0),
      error_status:
        row.error_status === null || row.error_status === undefined
          ? null
          : Number(row.error_status),
      reason: String(row.reason ?? ""),
      created_at_ms: Number(row.created_at_ms ?? 0),
      dead_lettered_at_ms: Number(row.dead_lettered_at_ms || row.failed_at_ms || 0),
      auth_json: row.auth_json === null || row.auth_json === undefined ? null : String(row.auth_json),
    }));
  }

  replayDeadLetters(opts?: WalDeadLetterReplayOptions): { replayed: number; batchIds: string[] } {
    const limit =
      opts?.limit !== undefined && Number.isFinite(opts.limit) && opts.limit > 0
        ? Math.min(MAX_DEAD_LETTER_ROWS, Math.floor(opts.limit))
        : MAX_DEAD_LETTER_ROWS;
    const allRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        `SELECT id, seq, batch_id, endpoint, content_type, content_encoding, source_type,
                event_count, byte_len, payload_base64, payload_sha256, attempts,
                error_status, reason, created_at_ms, failed_at_ms, dead_lettered_at_ms,
                auth_json
         FROM wal_dead_letter
         ORDER BY id ASC`,
      )
      .toArray();

    const idFilter = opts?.ids && opts.ids.length > 0 ? new Set(opts.ids) : null;
    const batchIdFilter = opts?.batchIds && opts.batchIds.length > 0 ? new Set(opts.batchIds) : null;
    const nowMs = opts?.nowMs ?? Date.now();

    let replayed = 0;
    const batchIds: string[] = [];

    for (const row of allRows) {
      if (replayed >= limit) break;
      const id = Number(row.id);
      const batchId = String(row.batch_id);
      if (idFilter && !idFilter.has(id)) continue;
      if (batchIdFilter && !batchIdFilter.has(batchId)) continue;

      const payloadB64 = String(row.payload_base64 ?? "");
      if (!payloadB64) continue;

      // Avoid UNIQUE constraint collision if the same batch_id is already queued.
      const existing = this.getBatchById(batchId);
      if (!existing) {
        this.sql.exec("DELETE FROM wal_acked_ids WHERE batch_id = ?", batchId);
        this.sql.exec(
          `INSERT INTO wal_batches (
             batch_id, endpoint, content_type, content_encoding, source_type,
             event_count, byte_len, payload_sha256, created_at_ms, attempts, last_error, payload_b64,
             auth_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
          batchId,
          String(row.endpoint),
          String(row.content_type ?? "application/x-ndjson"),
          String(row.content_encoding ?? "identity"),
          row.source_type === null || row.source_type === undefined
            ? null
            : String(row.source_type),
          Number(row.event_count ?? 1),
          Number(row.byte_len),
          String(row.payload_sha256 ?? ""),
          Number(row.created_at_ms || nowMs),
          payloadB64,
          row.auth_json === null || row.auth_json === undefined ? null : String(row.auth_json),
        );
      }
      this.sql.exec("DELETE FROM wal_dead_letter WHERE id = ?", id);
      replayed++;
      batchIds.push(batchId);
    }

    return { replayed, batchIds };
  }

  shredAll(): number {
    const before = this.pendingTotals().count;
    this.sql.exec("DELETE FROM wal_batches");
    this.sql.exec("DELETE FROM wal_acked_ids");
    this.sql.exec("DELETE FROM wal_dead_letter");
    this.sql.exec("DELETE FROM wal_meta");
    return before;
  }
}

/**
 * Per-enclave Durable Object embedded SQLite WAL (`idFromName("wal:" + enclave_id)`).
 */
export class EnclaveWalDO extends DurableObject<CloudflareWorkerEnv> {
  private readonly engine: EnclaveWalEngine;

  constructor(ctx: DurableObjectState, env: CloudflareWorkerEnv) {
    super(ctx, env);
    const storageAdapter = new DurableObjectSqlWalAdapter(ctx.storage.sql);
    const flusher: ContainerBatchFlusher = {
      flushToContainer: async (enclaveId, slug, batches, instanceType) => {
        const ns = resolveContainerNamespace(env, instanceType);
        const stub = getRegionalDoStub(ns, `enclave:${enclaveId}`, env);
        const internalSecret = env.CF_EDGE_DRIVER_TOKEN?.trim() ?? "";
        const resp = await stub.fetch("https://enclave-container.internal/__internal/wal-flush", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-nano-enclave-id": enclaveId,
            "x-nano-enclave-slug": slug,
            [INTERNAL_DO_SECRET_HEADER]: internalSecret,
          },
          body: JSON.stringify({ enclave_id: enclaveId, slug, batches }),
          signal: AbortSignal.timeout(WAL_FLUSH_FETCH_TIMEOUT_MS),
        });
        if (!resp.ok) {
          const text = await resp.text().catch(() => "");
          const msg = `container wal-flush rejected HTTP ${resp.status}: ${text.slice(0, 240)}`;
          if (isPermanentBatchReject(resp.status)) {
            throw new WalPermanentRejectError(msg, resp.status);
          }
          throw new Error(msg);
        }
        const wakeHeader = resp.headers.get("x-nano-wake-ms");
        const wakeLatencyMs = wakeHeader ? Number(wakeHeader) : undefined;
        const rawAck: unknown = await resp.json().catch(() => null);
        // STRICT commit receipt parsing: NEVER invent committed=true or synthetic segment_id!
        const ack = parseContainerCommitAck(rawAck);
        return {
          ack,
          wakeLatencyMs: Number.isFinite(wakeLatencyMs) ? wakeLatencyMs : undefined,
        };
      },
    };
    const alarms: AlarmScheduler = {
      getAlarm: () => ctx.storage.getAlarm(),
      setAlarm: (ms) => ctx.storage.setAlarm(ms),
      deleteAlarm: () => ctx.storage.deleteAlarm(),
    };
    this.engine = new EnclaveWalEngine(storageAdapter, flusher, alarms);
  }

  override async alarm(): Promise<void> {
    await this.engine.flushNow();
  }

  override async fetch(request: Request): Promise<Response> {
    if (!(await verifyInternalDoSecret(request, this.env.CF_EDGE_DRIVER_TOKEN))) {
      return Response.json(
        { code: "forbidden", message: "missing internal DO secret" },
        { status: 403 },
      );
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (request.method === "POST" && path === "/configure") {
        const body = (await request.json()) as {
          enclave_id: string;
          slug: string;
          plan_tier: string;
          sleep_policy?: Partial<EnclaveSleepPolicy>;
          eps_cap?: number;
          bytes_per_sec_cap?: number;
          container_instance_type?: ContainerInstanceType;
        };
        this.engine.configure(body.enclave_id, body.slug, body.plan_tier, body.sleep_policy, {
          eps_cap: body.eps_cap,
          bytes_per_sec_cap: body.bytes_per_sec_cap,
          container_instance_type: body.container_instance_type,
        });
        return Response.json({ ok: true, status: this.engine.status(body.enclave_id) });
      }

      if (request.method === "POST" && path === "/append") {
        const req = (await request.json()) as WalAppendRequest;
        const rawSourceType = req.source_type ?? request.headers.get("x-nano-source-type") ?? "";
        req.source_type = rawSourceType
          ? extractSourceType(new Headers({ "x-source-type": rawSourceType }))
          : null;
        const result = await this.engine.append(req);
        return Response.json(result, { status: 200 });
      }

      if (request.method === "POST" && path === "/flush") {
        const enclaveId = request.headers.get("x-nano-enclave-id") ?? undefined;
        const report = await this.engine.flushNow(enclaveId);
        return Response.json(report, { status: report.error ? 502 : 200 });
      }

      if (request.method === "POST" && path === "/__internal/container-state") {
        const body = (await request.json().catch(() => null)) as {
          enclave_id?: string;
          awake?: boolean;
          awake_until_ms?: number;
          flush_pending?: boolean;
        } | null;
        const enclaveId = body?.enclave_id ?? request.headers.get("x-nano-enclave-id") ?? "";
        if (!enclaveId) {
          return Response.json({ error: "missing enclave_id" }, { status: 400 });
        }
        const res = await this.engine.setContainerAwakeState(
          enclaveId,
          Boolean(body?.awake),
          typeof body?.awake_until_ms === "number" ? body.awake_until_ms : 0,
          Boolean(body?.flush_pending),
        );
        return Response.json(res, { status: 200 });
      }

      if (
        request.method === "GET" &&
        (path === "/status" || path === "/__internal/stats" || path === "/stats")
      ) {
        const enclaveId = request.headers.get("x-nano-enclave-id") ?? undefined;
        return Response.json(this.engine.status(enclaveId));
      }

      if (
        request.method === "GET" &&
        (path === "/__internal/dead-letter" || path === "/dead-letter")
      ) {
        const enclaveId = request.headers.get("x-nano-enclave-id") ?? undefined;
        const limitRaw = url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : 100;
        return Response.json(
          this.engine.listDeadLetters(enclaveId, Number.isFinite(limit) ? limit : 100),
        );
      }

      if (
        request.method === "POST" &&
        (path === "/__internal/dead-letter/replay" || path === "/dead-letter/replay")
      ) {
        const enclaveId = request.headers.get("x-nano-enclave-id") ?? undefined;
        const body = (await request.json().catch(() => null)) as {
          ids?: number[];
          batch_ids?: string[];
          limit?: number;
        } | null;
        const result = await this.engine.replayDeadLetters(enclaveId, {
          ids: Array.isArray(body?.ids) ? body.ids : undefined,
          batchIds: Array.isArray(body?.batch_ids) ? body.batch_ids : undefined,
          limit: typeof body?.limit === "number" ? body.limit : undefined,
        });
        return Response.json(result);
      }

      if (request.method === "POST" && path === "/shred") {
        const enclaveId = request.headers.get("x-nano-enclave-id") ?? undefined;
        const result = await this.engine.shred(enclaveId);
        return Response.json(result);
      }

      return Response.json({ error: "not_found" }, { status: 404 });
    } catch (err) {
      if (err instanceof WalRateLimitError) {
        return Response.json(
          { code: "rate_limited", message: err.message },
          { status: 429, headers: { "retry-after": String(err.retryAfterSecs) } },
        );
      }
      if (err instanceof WalIdempotencyConflictError) {
        return Response.json(
          { code: "idempotency_conflict", message: err.message },
          { status: 409 },
        );
      }
      if (err instanceof WalInvalidInputError) {
        return Response.json(
          { code: "invalid_wal_request", message: err.message },
          { status: 400 },
        );
      }
      if (err instanceof WalBackpressureError) {
        return Response.json(
          { code: "wal_backpressure", message: err.message },
          { status: 503, headers: { "retry-after": "5" } },
        );
      }
      const message = err instanceof Error ? err.message : "WAL operation failed";
      const status = message.includes("cross-enclave") ? 403 : 500;
      return Response.json({ code: "wal_error", message }, { status });
    }
  }
}

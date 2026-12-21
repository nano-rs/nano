import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const PORT = Number(process.env.PORT || "8080");
const ENCLAVE_ID = process.env.NANO_ENCLAVE_ID || "unknown";
const ENCLAVE_SLUG = process.env.NANO_ENCLAVE_SLUG || "unknown";
const R2_BUCKET = process.env.NANO_COLD_TIER_BUCKET || "";
const R2_ENDPOINT = (process.env.NANO_COLD_TIER_ENDPOINT || "").replace(/\/$/, "");
const R2_REGION = process.env.NANO_COLD_TIER_REGION || "auto";
const R2_ACCESS_KEY_ID = process.env.AWS_ACCESS_KEY_ID || "";
const R2_SECRET_ACCESS_KEY = process.env.AWS_SECRET_ACCESS_KEY || "";
const R2_UPLOAD_MODE = process.env.NANO_R2_UPLOAD_MODE || "direct";
const R2_BRIDGE_URL = (process.env.NANO_R2_UPLOAD_BRIDGE_URL || "").replace(/\/$/, "");
const R2_BRIDGE_TOKEN = process.env.NANO_R2_UPLOAD_BRIDGE_TOKEN || "";
const CACHE_DIR = process.env.NANO_CACHE_DIR || "/tmp/nano-lru-cache";
const CACHE_MAX_BYTES = Number(process.env.NANO_CACHE_MAX_BYTES || String(512 * 1024 * 1024));
const BOOT_MS = Date.now();

fs.mkdirSync(CACHE_DIR, { recursive: true });

// In-memory LRU index mirroring NvmeLruCache bounded ephemeral disk behavior.
const lruIndex = new Map(); // r2_key -> { filePath, size, sha256, lastAccessMs }
let lruTotalBytes = 0;

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function encodeRfc3986Path(rawPath) {
  return rawPath
    .split("/")
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()))
    .join("/");
}

/** Minimal AWS SigV4 S3 request against Cloudflare R2 path-style endpoint. */
async function r2SigV4Fetch(method, bucket, objectKey, bodyBuf) {
  if (!R2_ENDPOINT || !R2_ACCESS_KEY_ID || !R2_SECRET_ACCESS_KEY) {
    throw new Error("R2 direct S3 credentials not configured in container env");
  }
  const ep = new URL(R2_ENDPOINT);
  const canonicalUri = encodeRfc3986Path(`/${bucket}/${objectKey.replace(/^\/+/, "")}`);
  const targetUrl = `${ep.protocol}//${ep.host}${canonicalUri}`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payload = bodyBuf ?? Buffer.alloc(0);
  const payloadHash = sha256Hex(payload);

  const canonicalHeaders =
    `host:${ep.host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalRequest = [
    method,
    canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${R2_REGION}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(Buffer.from(canonicalRequest, "utf8")),
  ].join("\n");

  const kDate = hmacSha256(Buffer.from(`AWS4${R2_SECRET_ACCESS_KEY}`, "utf8"), dateStamp);
  const kRegion = hmacSha256(kDate, R2_REGION);
  const kService = hmacSha256(kRegion, "s3");
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${R2_ACCESS_KEY_ID}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const started = Date.now();
  const resp = await fetch(targetUrl, {
    method,
    headers: {
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
      authorization,
      ...(method === "PUT" ? { "content-type": "application/octet-stream" } : {}),
    },
    body: method === "PUT" ? payload : undefined,
  });
  const elapsedMs = Math.max(0, Date.now() - started);
  const respBuf = Buffer.from(await resp.arrayBuffer());
  return { status: resp.status, body: respBuf, elapsedMs };
}

async function uploadViaWorkerBridge(objectKey, segmentBuf) {
  if (!R2_BRIDGE_URL || !R2_BRIDGE_TOKEN) {
    throw new Error("NANO_R2_UPLOAD_BRIDGE_URL or token not configured");
  }
  const started = Date.now();
  const resp = await fetch(`${R2_BRIDGE_URL}/${objectKey}`, {
    method: "PUT",
    headers: {
      authorization: `Bearer ${R2_BRIDGE_TOKEN}`,
      "content-type": "application/octet-stream",
    },
    body: segmentBuf,
  });
  const elapsedMs = Math.max(0, Date.now() - started);
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`worker R2 bridge PUT failed HTTP ${resp.status}: ${text.slice(0, 200)}`);
  }
  return { status: resp.status, elapsedMs, meta: JSON.parse(text) };
}

/**
 * Builds a deterministic framed `.seg` blob:
 *   8-byte magic "OCSFSEG1" | 4-byte uint32BE payload len | gzip(NDJSON OCSF records) | 32-byte SHA-256
 */
function buildFramedSegment(events) {
  const ndjson = Buffer.from(events.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");
  const compressed = zlib.gzipSync(ndjson, { level: 6 });
  const magic = Buffer.from("OCSFSEG1", "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(compressed.byteLength, 0);
  const body = Buffer.concat([magic, lenBuf, compressed]);
  const trailer = crypto.createHash("sha256").update(body).digest();
  const full = Buffer.concat([body, trailer]);
  return { segmentBuf: full, sha256: sha256Hex(full), rawBytes: ndjson.byteLength };
}

function decodeFramedSegment(segmentBuf) {
  if (segmentBuf.byteLength < 8 + 4 + 32) {
    throw new Error("corrupt segment: truncated");
  }
  const magic = segmentBuf.subarray(0, 8).toString("ascii");
  if (magic !== "OCSFSEG1") {
    throw new Error(`corrupt segment: unexpected magic ${magic}`);
  }
  const payloadLen = segmentBuf.readUInt32BE(8);
  const body = segmentBuf.subarray(0, 12 + payloadLen);
  const trailer = segmentBuf.subarray(12 + payloadLen, 12 + payloadLen + 32);
  const expected = crypto.createHash("sha256").update(body).digest();
  if (!crypto.timingSafeEqual(trailer, expected)) {
    throw new Error("corrupt segment: trailer SHA-256 mismatch");
  }
  const compressed = segmentBuf.subarray(12, 12 + payloadLen);
  const ndjson = zlib.gunzipSync(compressed).toString("utf8");
  return ndjson
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l));
}

function cachePathForKey(r2Key) {
  return path.join(CACHE_DIR, `${sha256Hex(Buffer.from(r2Key, "utf8"))}.seg`);
}

function putLruCache(r2Key, segmentBuf, digest) {
  const filePath = cachePathForKey(r2Key);
  const tmpPath = `${filePath}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmpPath, segmentBuf);
  fs.renameSync(tmpPath, filePath);

  const prev = lruIndex.get(r2Key);
  if (prev) {
    lruTotalBytes = Math.max(0, lruTotalBytes - prev.size);
    lruIndex.delete(r2Key);
  }
  lruIndex.set(r2Key, { filePath, size: segmentBuf.byteLength, sha256: digest, lastAccessMs: Date.now() });
  lruTotalBytes += segmentBuf.byteLength;

  while (lruTotalBytes > CACHE_MAX_BYTES && lruIndex.size > 1) {
    const oldestKey = lruIndex.keys().next().value;
    const entry = lruIndex.get(oldestKey);
    lruIndex.delete(oldestKey);
    if (entry) {
      lruTotalBytes = Math.max(0, lruTotalBytes - entry.size);
      try {
        fs.unlinkSync(entry.filePath);
      } catch {
        // ignore already removed
      }
    }
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > 24 * 1024 * 1024) {
        reject(new Error("request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw.length > 0 ? JSON.parse(raw) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://localhost:${PORT}`);

    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, {
        status: "ok",
        enclave_id: ENCLAVE_ID,
        slug: ENCLAVE_SLUG,
        r2_bucket: R2_BUCKET,
        r2_upload_mode: R2_UPLOAD_MODE,
        uptime_ms: Date.now() - BOOT_MS,
        cache_entries: lruIndex.size,
        cache_bytes: lruTotalBytes,
      });
    }

    if (req.method === "POST" && url.pathname === "/internal/wal/ingest-batch") {
      const expectedCtrlToken = (process.env.NANO_INTERNAL_CONTROL_TOKEN || "").trim();
      if (expectedCtrlToken) {
        const auth = String(req.headers.authorization || "").trim();
        const provided = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
        const a = Buffer.from(provided);
        const b = Buffer.from(expectedCtrlToken);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          return sendJson(res, 401, { error: "unauthorized internal wal batch token" });
        }
      }
      const body = await readJsonBody(req);
      const batches = Array.isArray(body.batches) ? body.batches : [];
      if (batches.length === 0) {
        return sendJson(res, 400, { error: "empty batches" });
      }
      const events = [];
      const ackedSeqs = [];
      for (const batch of batches) {
        ackedSeqs.push(batch.seq);
        const rawBytes = Buffer.from(batch.payload_b64 || batch.payload_base64 || "", "base64");
        const decoded =
          batch.content_encoding === "gzip" ? zlib.gunzipSync(rawBytes) : rawBytes;
        const text = decoded.toString("utf8");
        for (const line of text.split("\n")) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const parsed = JSON.parse(trimmed);
            events.push({
              ...parsed,
              _nano_enclave_id: ENCLAVE_ID,
              _nano_batch_id: batch.batch_id,
            });
          } catch {
            events.push({
              class_uid: 0,
              message: trimmed,
              _nano_enclave_id: ENCLAVE_ID,
              _nano_batch_id: batch.batch_id,
            });
          }
        }
      }

      const segmentId = `seg-${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;
      const r2Key = `enclaves/${ENCLAVE_ID}/segments/${segmentId}.seg`;
      const { segmentBuf, sha256, rawBytes } = buildFramedSegment(events);

      let r2PutMs = 0;
      let usedMode = R2_UPLOAD_MODE;
      if (R2_UPLOAD_MODE === "worker_binding" && R2_BRIDGE_URL && R2_BRIDGE_TOKEN) {
        const up = await uploadViaWorkerBridge(r2Key, segmentBuf);
        r2PutMs = up.elapsedMs;
      } else {
        usedMode = "direct";
        const putRes = await r2SigV4Fetch("PUT", R2_BUCKET, r2Key, segmentBuf);
        if (putRes.status < 200 || putRes.status >= 300) {
          return sendJson(res, 502, {
            error: `R2 direct PUT failed HTTP ${putRes.status}: ${putRes.body.toString("utf8").slice(0, 200)}`,
          });
        }
        r2PutMs = putRes.elapsedMs;
      }

      putLruCache(r2Key, segmentBuf, sha256);

      return sendJson(res, 200, {
        committed: true,
        segment_id: segmentId,
        r2_key: r2Key,
        sha256,
        acked_seqs: ackedSeqs,
        bytes_written: segmentBuf.byteLength,
        raw_bytes: rawBytes,
        event_count: events.length,
        upload_mode: usedMode,
        r2_put_ms: r2PutMs,
      });
    }

    // Search endpoint testing NvmeLruCache cold R2 download (with SHA-256 check) vs warm disk hit.
    if (req.method === "GET" && url.pathname === "/search") {
      const started = Date.now();
      const needle = (url.searchParams.get("q") || "").toLowerCase();
      const r2Key = url.searchParams.get("r2_key") || "";
      const expectedSha = (url.searchParams.get("expected_sha256") || "").toLowerCase();
      const evictCache = url.searchParams.get("evict_cache") === "1";

      if (!r2Key) {
        return sendJson(res, 400, { error: "r2_key query param is required" });
      }
      if (evictCache) {
        const prev = lruIndex.get(r2Key);
        if (prev) {
          lruTotalBytes = Math.max(0, lruTotalBytes - prev.size);
          lruIndex.delete(r2Key);
          try {
            fs.unlinkSync(prev.filePath);
          } catch {
            // ignore
          }
        }
      }

      let cacheHit = false;
      let r2FetchMs = 0;
      let segmentBuf;

      const cached = lruIndex.get(r2Key);
      if (cached && fs.existsSync(cached.filePath)) {
        cacheHit = true;
        segmentBuf = fs.readFileSync(cached.filePath);
        cached.lastAccessMs = Date.now();
        // Refresh LRU position.
        lruIndex.delete(r2Key);
        lruIndex.set(r2Key, cached);
      } else {
        const getRes = await r2SigV4Fetch("GET", R2_BUCKET, r2Key);
        r2FetchMs = getRes.elapsedMs;
        if (getRes.status !== 200) {
          return sendJson(res, 502, { error: `R2 GET failed HTTP ${getRes.status}` });
        }
        segmentBuf = getRes.body;
        const actualSha = sha256Hex(segmentBuf);
        if (expectedSha && actualSha !== expectedSha) {
          return sendJson(res, 502, { error: "R2 segment SHA-256 integrity mismatch" });
        }
        putLruCache(r2Key, segmentBuf, actualSha);
      }

      const scanStart = Date.now();
      const records = decodeFramedSegment(segmentBuf);
      const matched = needle
        ? records.filter((r) => JSON.stringify(r).toLowerCase().includes(needle))
        : records;
      const scanMs = Math.max(0, Date.now() - scanStart);
      const totalMs = Math.max(0, Date.now() - started);

      return sendJson(res, 200, {
        enclave_id: ENCLAVE_ID,
        slug: ENCLAVE_SLUG,
        r2_key: r2Key,
        cache_hit: cacheHit,
        r2_fetch_ms: r2FetchMs,
        scan_ms: scanMs,
        total_ms: totalMs,
        total_events: records.length,
        matched_events: matched.length,
        sample: matched.slice(0, 3),
      });
    }

    // Empirical cross-enclave R2 bucket isolation probe executed from INSIDE the live container.
    if (req.method === "POST" && url.pathname === "/internal/bench/cross-r2-probe") {
      const body = await readJsonBody(req);
      const targetBucket = String(body.target_bucket || "");
      const key = String(body.object_key || `enclaves/${ENCLAVE_ID}/probe.txt`);
      const probeBuf = Buffer.from(`probe-from-${ENCLAVE_SLUG}-${Date.now()}`, "utf8");
      const putRes = await r2SigV4Fetch("PUT", targetBucket, key, probeBuf);
      const getRes = await r2SigV4Fetch("GET", targetBucket, key);
      if (putRes.status >= 200 && putRes.status < 300) {
        await r2SigV4Fetch("DELETE", targetBucket, key).catch(() => {});
      }
      return sendJson(res, 200, {
        caller_slug: ENCLAVE_SLUG,
        caller_bucket: R2_BUCKET,
        target_bucket: targetBucket,
        put_status: putRes.status,
        get_status: getRes.status,
        put_ms: putRes.elapsedMs,
      });
    }

    // Empirical Container->R2 direct PUT vs Worker-binding R2 PUT comparison.
    if (req.method === "POST" && url.pathname === "/internal/bench/r2-compare") {
      const body = await readJsonBody(req);
      const payloadBytes = Math.min(2 * 1024 * 1024, Math.max(1024, Number(body.bytes || 65536)));
      const buf = crypto.randomBytes(payloadBytes);
      const directKey = `enclaves/${ENCLAVE_ID}/bench/direct-${Date.now()}.bin`;
      const directRes = await r2SigV4Fetch("PUT", R2_BUCKET, directKey, buf);
      if (directRes.status >= 200 && directRes.status < 300) {
        await r2SigV4Fetch("DELETE", R2_BUCKET, directKey).catch(() => {});
      }

      let bridgeResult = null;
      if (R2_BRIDGE_URL && R2_BRIDGE_TOKEN) {
        const bridgeKey = `enclaves/${ENCLAVE_ID}/bench/bridge-${Date.now()}.bin`;
        try {
          const bRes = await uploadViaWorkerBridge(bridgeKey, buf);
          bridgeResult = {
            status: bRes.status,
            total_ms: bRes.elapsedMs,
            worker_r2_put_ms: bRes.meta?.r2_put_ms ?? null,
            sha256: bRes.meta?.sha256 ?? null,
          };
        } catch (err) {
          bridgeResult = { error: err instanceof Error ? err.message : String(err) };
        }
      }

      return sendJson(res, 200, {
        payload_bytes: payloadBytes,
        direct_r2_put: { status: directRes.status, ms: directRes.elapsedMs },
        worker_binding_r2_put: bridgeResult,
      });
    }

    return sendJson(res, 404, { error: "not_found", path: url.pathname });
  } catch (err) {
    return sendJson(res, 500, {
      error: err instanceof Error ? err.message : String(err),
    });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(
    JSON.stringify({
      msg: "nano-cf-mssp-bench-container listening",
      port: PORT,
      enclave_id: ENCLAVE_ID,
      slug: ENCLAVE_SLUG,
      r2_bucket: R2_BUCKET,
    }),
  );
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 250).unref();
  });
}

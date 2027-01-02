// SPDX-License-Identifier: AGPL-3.0-or-later

//! Search Result Cache — Valkey/Redis-backed full result caching
//!
//! Caches complete search responses (including AI enrichment) so that
//! shared links, page refreshes, and repeat queries return instantly
//! without re-executing SQL or calling the LLM.

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::{SearchRequest, SearchResponse};
use serde::Serialize;
use serde::de::DeserializeOwned;
use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use tracing::{debug, info, warn};

/// TTL for cached search results.
///
/// NAN-1027: shortened from 7 days. SIEM data is live — late-arriving events
/// change query results constantly. A multi-day cache risks serving "we're
/// clean" results long after a real detection lands in the data.
///
/// NAN-1596: 90s → 300s. 90s deduped same-session patterns (page refreshes,
/// dashboard panel re-renders, companion endpoints on one page load) but a
/// copy/pasted/shared link (Slack, ticket, case note) is clicked minutes
/// later, by which point the 90s entry has always expired — so the recipient
/// paid a full SQL re-run and the "instant shared view" never fired. 300s
/// keeps those links warm. Safe because (a) empty / "0 hits" results are
/// still never cached (`skip_cache_reason`), so the most dangerous stale
/// entry can't occur, and (b) the NAN-1595 "cached Ns ago · refresh" badge
/// discloses staleness and offers a one-click live re-run. 300s is the
/// guardrail ceiling — still far short of outliving a working session.
const CACHE_TTL_SECS: u64 = 300;

/// Max result size to cache (1MB compressed)
const MAX_CACHE_SIZE: usize = 1_024 * 1_024;

/// Max uncompressed JSON payload size accepted on cache read or write (16 MiB, Carbon #480 #4).
/// Bounds both gzip decompression bombs on read (`GzDecoder::take(MAX + 1)`) and raw JSON
/// serialization spikes on write.
pub const MAX_CACHE_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Max rows to cache (results larger than this are not cached)
const MAX_CACHEABLE_ROWS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheCodecError {
    RawSizeExceeded,
    CompressedSizeExceeded,
    DecompressedTooLarge,
    Io,
    Serialize,
}

/// Sink writer that fails fast with `WriteZero` once `limit` bytes are exceeded.
struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "compressed cache payload exceeded limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Pass-through writer that counts raw uncompressed bytes and aborts once `limit` is exceeded.
struct BoundedRawWriter<W: Write> {
    inner: W,
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl<W: Write> BoundedRawWriter<W> {
    fn new(inner: W, limit: usize) -> Self {
        Self {
            inner,
            written: 0,
            limit,
            exceeded: false,
        }
    }
}

impl<W: Write> Write for BoundedRawWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "uncompressed cache payload exceeded limit",
            ));
        }
        let n = self.inner.write(data)?;
        self.written = self.written.saturating_add(n);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stream-serialize `value` as JSON directly into a byte-capped gzip encoder, aborting
/// immediately once raw JSON bytes exceed `max_raw_bytes` OR compressed bytes exceed
/// `max_compressed_bytes` (zero intermediate `serde_json::to_vec` allocation, Carbon #480 #4).
pub(crate) fn serialize_and_compress_bounded<T: Serialize + ?Sized>(
    value: &T,
    max_raw_bytes: usize,
    max_compressed_bytes: usize,
) -> Result<(Vec<u8>, usize), CacheCodecError> {
    let encoder = GzEncoder::new(BoundedVecWriter::new(max_compressed_bytes), Compression::fast());
    let mut raw_writer = BoundedRawWriter::new(encoder, max_raw_bytes);
    if let Err(err) = serde_json::to_writer(&mut raw_writer, value) {
        if raw_writer.exceeded {
            return Err(CacheCodecError::RawSizeExceeded);
        }
        if raw_writer.inner.get_ref().exceeded {
            return Err(CacheCodecError::CompressedSizeExceeded);
        }
        if err.is_io() {
            return Err(CacheCodecError::Io);
        }
        return Err(CacheCodecError::Serialize);
    }
    let raw_len = raw_writer.written;
    let bounded_sink = match raw_writer.inner.finish() {
        Ok(sink) => sink,
        Err(_) => {
            return Err(CacheCodecError::CompressedSizeExceeded);
        }
    };
    if bounded_sink.exceeded || bounded_sink.buf.len() > max_compressed_bytes {
        return Err(CacheCodecError::CompressedSizeExceeded);
    }
    Ok((bounded_sink.buf, raw_len))
}

/// Decompress a gzip cache payload while capping output at `max_uncompressed_bytes` using
/// `.take(max + 1)` so decompression bombs are rejected cleanly before blowing heap RAM
/// (Carbon #480 #4).
pub(crate) fn decompress_bounded(
    compressed: &[u8],
    max_uncompressed_bytes: usize,
) -> Result<Vec<u8>, CacheCodecError> {
    let decoder = GzDecoder::new(compressed);
    let cap = max_uncompressed_bytes.saturating_add(1) as u64;
    let mut limited = decoder.take(cap);
    let mut out = Vec::new();
    if limited.read_to_end(&mut out).is_err() {
        return Err(CacheCodecError::Io);
    }
    if out.len() > max_uncompressed_bytes {
        return Err(CacheCodecError::DecompressedTooLarge);
    }
    Ok(out)
}

/// Borrowing serialization wrapper for [`SearchResponse`] that omits per-request timing fields
/// (`server_wall_ms`, `queue_wait_ms`) with ZERO `SearchResponse::clone()` (Carbon #480 #4).
#[derive(Serialize)]
struct CachedSearchResponseRef<'a> {
    results: &'a [serde_json::Value],
    total_count: u64,
    execution_time_ms: u64,
    fields: &'a [nanosiem_core::search::FieldInfo],
    generated_sql: &'a Option<nanosiem_core::search::display_sql::DisplaySql>,
    #[serde(skip_serializing_if = "Option::is_none")]
    histogram: &'a Option<Vec<nanosiem_core::search::HistogramBucket>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warnings: &'a Option<Vec<nanosiem_core::search::QueryWarningOutput>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cost_score: &'a Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_type: &'a Option<nanosiem_core::search::DisplayType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column_order: &'a Option<Vec<String>>,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    deep_scan: &'a Option<bool>,
}

impl<'a> From<&'a SearchResponse> for CachedSearchResponseRef<'a> {
    fn from(resp: &'a SearchResponse) -> Self {
        let SearchResponse {
            results,
            total_count,
            execution_time_ms,
            server_wall_ms: _,
            queue_wait_ms: _,
            fields,
            generated_sql,
            histogram,
            warnings,
            cost_score,
            display_type,
            column_order,
            truncated,
            deep_scan,
        } = resp;
        Self {
            results,
            total_count: *total_count,
            execution_time_ms: *execution_time_ms,
            fields,
            generated_sql,
            histogram,
            warnings,
            cost_score,
            display_type,
            column_order,
            truncated: *truncated,
            deep_scan,
        }
    }
}

/// Returns `true` when `warnings` indicates an incomplete, degraded, or transient-failure
/// search result that must NOT be persisted in `SearchResultCache` (Fable rc17 P1 #7).
///
/// Benign informational notes (e.g., `AUTO_SORT_APPLIED`, `OCSF_ACTION_COLUMN`,
/// `OCSF_EXT_REMAPPED`, `PREVALENCE_SKIPPED_SCOPE`) stay cacheable.
pub fn response_has_uncacheable_warnings(
    warnings: Option<&[nanosiem_core::search::QueryWarningOutput]>,
) -> bool {
    let Some(warnings) = warnings else {
        return false;
    };
    warnings.iter().any(|w| {
        let code = w.code.trim().to_ascii_uppercase();
        matches!(
            code.as_str(),
            "PARTIAL_RESULTS_DEGRADED"
                | "HISTOGRAM_PARTIAL"
                | "ENRICHMENT_DEGRADED"
                | "JOIN_SUBSEARCH_TRUNCATED"
                | "JOIN_OUTPUT_TRUNCATED"
                | "APPEND_SUBSEARCH_TRUNCATED"
                | "POST_PROCESSING_TRUNCATED"
                | "PREVALENCE_UNAVAILABLE"
                | "RESOLVE_IDENTITY_UNAVAILABLE"
                | "LOOKUP_UNAVAILABLE"
                | "INPUTLOOKUP_UNAVAILABLE"
                | "AI_PIPE_SKIPPED"
                | "AI_PIPE_ERROR"
        ) || code.contains("PARTIAL")
            || code.contains("DEGRADED")
            || code.contains("UNAVAILABLE")
    })
}

/// Decide whether a response is cacheable. Returns `Some(reason)` when the
/// response should be skipped, or `None` when it's safe to cache.
///
/// NAN-1027: empty results are never cached. For a SIEM a stale "0 hits"
/// is the most dangerous cache entry — analysts conclude "we're clean"
/// when late-arriving data would actually match. The recompute cost on
/// an empty query is trivial vs. the correctness risk.
fn skip_cache_reason(response: &SearchResponse) -> Option<&'static str> {
    if response.results.is_empty() {
        return Some("empty result set (NAN-1027)");
    }
    if response.results.len() > MAX_CACHEABLE_ROWS {
        return Some("result row count exceeds MAX_CACHEABLE_ROWS");
    }
    if response_has_uncacheable_warnings(response.warnings.as_deref()) {
        return Some("response contains degraded or partial warnings (Fable rc17 P1 #7)");
    }
    None
}

/// NAN-4664: a conservative normal form of an nPL query for cache and
/// in-flight identity. Leading and trailing whitespace is trimmed, and runs
/// of spaces and tabs outside `"..."` / `'...'` strings collapse to one space.
/// It never changes meaning: newlines are kept (a `//` comment ends at one),
/// and a query containing `/` (regex literals, comments, division), `\` or
/// a backtick, or with an unbalanced quote, is only trimmed.
pub fn normalize_query(query: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = query.trim();
    if trimmed.contains(['/', '\\', '`']) {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut quote: Option<char> = None;
    let mut pending_space = false;
    for c in trimmed.chars() {
        match quote {
            Some(q) => {
                out.push(c);
                if c == q {
                    quote = None;
                }
            }
            None if c == ' ' || c == '\t' => pending_space = true,
            None => {
                if pending_space {
                    out.push(' ');
                    pending_space = false;
                }
                if c == '"' || c == '\'' {
                    quote = Some(c);
                }
                out.push(c);
            }
        }
    }
    if quote.is_some() || out == trimmed {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    // The lexical pass above guesses where strings are. The parser is the
    // authority: collapse only when the collapsed text parses to exactly the
    // same query; otherwise keep the trimmed text, which never merges meanings.
    if parses_identically(trimmed, &out) {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    }
}

/// Whether two nPL texts parse to the same AST (both must parse).
pub(crate) fn parses_identically(a: &str, b: &str) -> bool {
    matches!(
        (nanosiem_core::query::parse_query(a), nanosiem_core::query::parse_query(b)),
        (Ok(left), Ok(right)) if left == right
    )
}

/// NAN-4664: whether this request may READ the Redis result cache.
/// `use_cache` is tri-state on the wire: absent keeps the historical
/// behavior (read), an explicit `true` reads, an explicit `false` skips the
/// read (a fresh run that still writes the cache and still shares an
/// identical in-flight run). The `x-nano-cache-bypass` header always skips
/// the read.
pub fn reads_result_cache(bypass: bool, explicit_use_cache: Option<bool>) -> bool {
    !bypass && explicit_use_cache.unwrap_or(true)
}

/// Whether a pre-parsed nPL AST reads state outside its window's events: lookup
/// tables, IOC lookup/feed sources, or `| ai` (billed per member). An
/// unparseable query (`None`) counts as reading such state (`CP-12`).
pub(crate) fn reads_state_outside_the_events_parsed(
    parsed: Option<&nanosiem_core::query::Query>,
) -> bool {
    use nanosiem_core::query::{Command, Query, SearchExpr};
    fn expr(e: &SearchExpr) -> bool {
        match e {
            SearchExpr::IocMatch { feed, lookup, .. } => feed.is_some() || lookup.is_some(),
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => expr(l) || expr(r),
            SearchExpr::Not(i) | SearchExpr::Group(i) => expr(i),
            SearchExpr::InSubsearch { subsearch, .. } => node(subsearch),
            _ => false,
        }
    }
    fn node(q: &Query) -> bool {
        match q {
            Query::Search(e) => expr(e),
            Query::Piped { source, command } => {
                node(source)
                    || matches!(
                        command,
                        Command::Lookup { .. } | Command::InputLookup { .. } | Command::Ai { .. }
                    )
                    || match command {
                        Command::Append { subsearch, .. } | Command::Join { subsearch, .. } => {
                            node(subsearch)
                        }
                        Command::Where { condition } => expr(condition),
                        _ => false,
                    }
            }
        }
    }
    parsed.map_or(true, |q| {
        node(q) || crate::nano_ocsf::backend::query_ast_uses_identity_enrichment(q)
    })
}

/// Bound on one Redis round trip. While Valkey is down the
/// `ConnectionManager` parks every command on its reconnect future (about
/// 12 s with the default 6 retries); without this bound every search and
/// dashboard panel stalled for the whole outage instead of treating it as a
/// cache miss and running the query.
const REDIS_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(750);

async fn bounded<T>(
    op: impl std::future::Future<Output = redis::RedisResult<T>>,
) -> redis::RedisResult<T> {
    tokio::time::timeout(REDIS_OP_TIMEOUT, op).await.unwrap_or_else(|_| {
        Err(redis::RedisError::from(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "search result cache: Redis command timed out",
        )))
    })
}

/// Search result cache backed by Valkey/Redis
#[derive(Clone)]
pub struct SearchResultCache {
    conn: ConnectionManager,
}

fn redact_redis_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    if let Some((_, host_and_path)) = rest.rsplit_once('@') {
        format!("{scheme}://***@{host_and_path}")
    } else {
        raw.to_string()
    }
}

impl SearchResultCache {
    /// Connect to Valkey/Redis. Returns None if connection fails (graceful degradation).
    pub async fn connect(redis_url: &str) -> Option<Self> {
        let safe_url = redact_redis_url(redis_url);
        let client = match redis::Client::open(redis_url) {
            Ok(c) => c,
            Err(e) => {
                warn!("Search result cache: failed to create Redis client for {}: {}", safe_url, e);
                return None;
            }
        };

        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ConnectionManager::new(client),
        )
        .await
        {
            Ok(Ok(conn)) => {
                info!("Search result cache connected to {}", safe_url);
                Some(Self { conn })
            }
            Ok(Err(e)) => {
                warn!(
                    "Search result cache: failed to connect to {} (caching disabled): {}",
                    safe_url, e
                );
                None
            }
            Err(_) => {
                warn!(
                    "Search result cache: timed out connecting to {} (caching disabled)",
                    safe_url
                );
                None
            }
        }
    }

    /// Compute a deterministic cache key from the search request, effective scope, and
    /// optional explicit tenant boundary (Carbon-14 P0-1).
    pub fn cache_key_for_tenant(
        request: &SearchRequest,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> String {
        let include_sql: &[u8] = if request.include_sql.unwrap_or(false) {
            b"sql1"
        } else {
            b"sql0"
        };
        let tenant = tenant_id.unwrap_or("").as_bytes();
        Self::search_identity_key("search", request, scope, &[include_sql, tenant])
    }

    /// Compute a deterministic cache key from the search request AND the
    /// caller's effective source-scope deny-set.
    /// Includes all query-affecting fields so that different source_type,
    /// table_view, or skip_histogram settings produce distinct cache entries.
    /// Uses SHA-256 for collision resistance.
    ///
    /// NAN-1799: `scope` is the EFFECTIVE deny-set (per-user source scope
    /// unioned with the audit gate, composed by the handler). The service
    /// injects the exclusion into the executed SQL, so the same request text
    /// produces DIFFERENT result sets for different scopes — the scope must
    /// be part of result identity or two users collide on one key and one is
    /// served the other's rows from cache (cross-user data leak).
    pub fn cache_key(request: &SearchRequest, scope: &ScopeSet) -> String {
        Self::cache_key_for_tenant(request, scope, None)
    }

    /// Tenant-scoped variant of [`Self::inflight_key_for`] (Carbon-14 P0-1).
    pub fn inflight_key_for_tenant(
        request: &SearchRequest,
        scope: &ScopeSet,
        authority: &[u8],
        tenant_id: Option<&str>,
    ) -> String {
        let include_sql: &[u8] = if request.include_sql.unwrap_or(false) { b"sql1" } else { b"sql0" };
        let use_cache: &[u8] = if request.use_cache { b"uc1" } else { b"uc0" };
        let tenant = tenant_id.unwrap_or("").as_bytes();
        Self::search_identity_key(
            "inflight",
            request,
            scope,
            &[include_sql, use_cache, authority, tenant],
        )
    }

    /// NAN-4664: the identity of one in-flight search run, shared by every
    /// identical concurrent request: everything [`Self::cache_key`] folds
    /// (effective source and artifact deny sets, normalized query, exact time
    /// bounds, limit, offset, result-shaping flags, dataset) plus
    /// `include_sql`, which shapes the response too, `use_cache` (an explicit
    /// `true` lets ClickHouse serve its own query cache, so a `false` caller
    /// never follows such a run) and `authority`, the caller's server-resolved
    /// authority fingerprint (admission priority, i.e. its ClickHouse budgets).
    pub fn inflight_key_for(request: &SearchRequest, scope: &ScopeSet, authority: &[u8]) -> String {
        Self::inflight_key_for_tenant(request, scope, authority, None)
    }

    pub(crate) fn search_identity_key(
        prefix: &str,
        request: &SearchRequest,
        scope: &ScopeSet,
        extra: &[&[u8]],
    ) -> String {
        let query = normalize_query(&request.query);
        let start = request.time_range.start.timestamp_micros().to_string();
        let end = request.time_range.end.timestamp_micros().to_string();
        let limit = request.limit.unwrap_or(100).to_string();
        let offset = request.offset.unwrap_or(0).to_string();
        // Length-prefixed components (see `companion_key`): the query is
        // free-form and contains `|`, so a delimiter join is collision-prone.
        let mut components: Vec<&[u8]> = vec![
            query.as_bytes(),
            start.as_bytes(),
            end.as_bytes(),
            limit.as_bytes(),
            offset.as_bytes(),
            if request.table_view { b"tv1" } else { b"tv0" },
            if request.skip_histogram { b"sh1" } else { b"sh0" },
            if request.skip_field_stats { b"sf1" } else { b"sf0" },
            // NAN-1569: the same nPL string runs against different physical
            // tables per dataset (logs / otel_spans / otel_metrics). Without
            // this, a query cached for one dataset is served for another →
            // cross-dataset cache poisoning.
            request.dataset.as_deref().unwrap_or("logs").as_bytes(),
        ];
        if request.deep_scan.unwrap_or(false) {
            components.push(b"ds1");
        }
        components.extend_from_slice(extra);
        Self::companion_key(prefix, &components, scope)
    }

    /// Try to get a cached search response for this request under the
    /// caller's effective scope and optional tenant boundary (Carbon-14 P0-1).
    pub async fn get_for_tenant(
        &self,
        request: &SearchRequest,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Option<SearchResponse> {
        let key = Self::cache_key_for_tenant(request, scope, tenant_id);
        let mut conn = self.conn.clone();

        let data: Option<Vec<u8>> = match bounded(conn.get::<_, Option<Vec<u8>>>(&key)).await {
            Ok(d) => {
                if d.is_none() {
                    info!(cache_key = %key, "Search cache MISS");
                }
                d
            }
            Err(e) => {
                debug!("Cache GET error for {}: {}", key, e);
                return None;
            }
        };

        let compressed = data?;
        let compressed_len = compressed.len();

        // Decompress off the Tokio async worker thread with a hard 16 MiB cap (Carbon #480 #4).
        let json_bytes = match tokio::task::spawn_blocking(move || {
            decompress_bounded(&compressed, MAX_CACHE_UNCOMPRESSED_BYTES)
        })
        .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(CacheCodecError::DecompressedTooLarge)) => {
                warn!(
                    cache_key = %key,
                    max_bytes = MAX_CACHE_UNCOMPRESSED_BYTES,
                    "Rejecting oversized compressed cache entry (>16 MiB uncompressed)"
                );
                return None;
            }
            Ok(Err(_)) | Err(_) => {
                warn!("Cache decompression error for {}", key);
                return None;
            }
        };

        // Deserialize
        match serde_json::from_slice::<SearchResponse>(&json_bytes) {
            Ok(response) => {
                info!(
                    cache_key = %key,
                    result_count = response.results.len(),
                    compressed_kb = format_args!("{:.1}", compressed_len as f64 / 1024.0),
                    "Search cache HIT"
                );
                Some(response)
            }
            Err(e) => {
                warn!("Cache deserialization error for {}: {}", key, e);
                None
            }
        }
    }

    /// Try to get a cached search response for this request under the
    /// caller's effective scope (NAN-1799 — see [`Self::cache_key`]).
    pub async fn get(&self, request: &SearchRequest, scope: &ScopeSet) -> Option<SearchResponse> {
        self.get_for_tenant(request, scope, None).await
    }

    /// Cache-aware search execution: returns a cached response on hit;
    /// on miss runs `run_search`, returns the live response, and populates
    /// the cache in the background via `tokio::spawn` so the caller isn't
    /// blocked on the Redis SET.
    ///
    /// NAN-702: used by `nanosiem-api/src/handlers/dashboards/query.rs:panel_query`
    /// so dashboards reuse the same compressed cache the search handler
    /// already populates. The search HTTP handler itself does not use this
    /// helper — it needs to record hit-vs-miss in different Prometheus
    /// labels (`piped_cached` vs `piped`), which would force this helper
    /// to grow a metrics-aware return shape. The duplication that's left
    /// (~10 lines, structurally similar) is small enough that visual
    /// review catches drift.
    pub async fn execute_or_cache<F, Fut, E>(
        &self,
        request: &SearchRequest,
        scope: &ScopeSet,
        run_search: F,
    ) -> Result<SearchResponse, E>
    where
        F: FnOnce(SearchRequest) -> Fut,
        Fut: std::future::Future<Output = Result<SearchResponse, E>>,
    {
        if let Some(cached) = self.get(request, scope).await {
            return Ok(cached);
        }
        let response = run_search(request.clone()).await?;
        let cache = self.clone();
        let req = request.clone();
        let scope = scope.clone();
        let resp = response.clone();
        tokio::spawn(async move {
            cache.set_for_tenant_owned(req, resp, scope, None).await;
        });
        Ok(response)
    }

    /// Store an owned search response in the cache, running streaming bounded JSON+gzip
    /// compression inside `spawn_blocking` with ZERO second `SearchResponse::clone()`
    /// (Carbon #480 #4).
    pub async fn set_for_tenant_owned(
        &self,
        request: SearchRequest,
        response: SearchResponse,
        scope: ScopeSet,
        tenant_id: Option<String>,
    ) {
        if let Some(reason) = skip_cache_reason(&response) {
            debug!("Skipping cache: {}", reason);
            return;
        }
        let key = Self::cache_key_for_tenant(&request, &scope, tenant_id.as_deref());
        let result_count = response.results.len();
        let mut conn = self.conn.clone();

        let encoded = tokio::task::spawn_blocking(move || {
            let borrowed = CachedSearchResponseRef::from(&response);
            serialize_and_compress_bounded(&borrowed, MAX_CACHE_UNCOMPRESSED_BYTES, MAX_CACHE_SIZE)
        })
        .await;

        let (compressed, raw_len) = match encoded {
            Ok(Ok(pair)) => pair,
            Ok(Err(CacheCodecError::RawSizeExceeded)) => {
                debug!(
                    cache_key = %key,
                    max_raw_kb = MAX_CACHE_UNCOMPRESSED_BYTES / 1024,
                    "Skipping cache: uncompressed JSON size exceeds 16 MiB cap"
                );
                return;
            }
            Ok(Err(CacheCodecError::CompressedSizeExceeded)) => {
                debug!(
                    cache_key = %key,
                    max_compressed_kb = MAX_CACHE_SIZE / 1024,
                    "Skipping cache: compressed size exceeds limit"
                );
                return;
            }
            Ok(Err(_)) | Err(_) => {
                debug!("Cache serialization/compression error for {}", key);
                return;
            }
        };

        let ttl = CACHE_TTL_SECS as i64;
        match bounded(conn.set_ex::<_, _, ()>(&key, &compressed[..], ttl as u64)).await {
            Ok(()) => {
                info!(
                    cache_key = %key,
                    result_count,
                    raw_kb = format_args!("{:.1}", raw_len as f64 / 1024.0),
                    compressed_kb = format_args!("{:.1}", compressed.len() as f64 / 1024.0),
                    "Search cache SET"
                );
            }
            Err(e) => {
                warn!("Cache SET error for {}: {}", key, e);
            }
        }
    }

    /// Store a search response in the cache under the caller's effective scope
    /// and optional explicit tenant boundary (Carbon-14 P0-1).
    pub async fn set_for_tenant(
        &self,
        request: &SearchRequest,
        response: &SearchResponse,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) {
        if let Some(reason) = skip_cache_reason(response) {
            debug!("Skipping cache: {}", reason);
            return;
        }

        let key = Self::cache_key_for_tenant(request, scope, tenant_id);
        let mut conn = self.conn.clone();

        // Request timing belongs to the current caller. Serialize via borrowing wrapper
        // (ZERO second `response.clone()`) directly into a byte-capped gzip encoder
        // (Carbon #480 #4).
        let borrowed = CachedSearchResponseRef::from(response);
        let (compressed, raw_len) = match serialize_and_compress_bounded(
            &borrowed,
            MAX_CACHE_UNCOMPRESSED_BYTES,
            MAX_CACHE_SIZE,
        ) {
            Ok(pair) => pair,
            Err(CacheCodecError::RawSizeExceeded) => {
                debug!(
                    cache_key = %key,
                    max_raw_kb = MAX_CACHE_UNCOMPRESSED_BYTES / 1024,
                    "Skipping cache: uncompressed JSON size exceeds 16 MiB cap"
                );
                return;
            }
            Err(CacheCodecError::CompressedSizeExceeded) => {
                debug!(
                    cache_key = %key,
                    max_compressed_kb = MAX_CACHE_SIZE / 1024,
                    "Skipping cache: compressed size exceeds limit"
                );
                return;
            }
            Err(_) => {
                debug!("Cache serialization/compression error for {}", key);
                return;
            }
        };

        let ttl = CACHE_TTL_SECS as i64;
        match bounded(conn.set_ex::<_, _, ()>(&key, &compressed[..], ttl as u64)).await {
            Ok(()) => {
                info!(
                    cache_key = %key,
                    result_count = response.results.len(),
                    raw_kb = format_args!("{:.1}", raw_len as f64 / 1024.0),
                    compressed_kb = format_args!("{:.1}", compressed.len() as f64 / 1024.0),
                    "Search cache SET"
                );
            }
            Err(e) => {
                warn!("Cache SET error for {}: {}", key, e);
            }
        }
    }

    /// Store a search response in the cache under the caller's effective
    /// scope (NAN-1799 — see [`Self::cache_key`]).
    pub async fn set(&self, request: &SearchRequest, response: &SearchResponse, scope: &ScopeSet) {
        self.set_for_tenant(request, response, scope, None).await;
    }

    // ── Generic companion-endpoint caching (NAN-1593) ──
    //
    // Only the main search response went through this cache. Companion
    // endpoints the search page also fires on every load / shared-link follow
    // — retro rollups (`/api/search/retro`) and field-stats (`/field-stats`) —
    // bypassed it, so each reload re-ran their full SQL. These generic helpers
    // give any serializable response the same compressed, TTL-bounded caching
    // under a caller-chosen keyspace. Callers build a deterministic key with
    // [`Self::companion_key`].
    //
    // Unlike NAN-1027's "never cache empties" rule for the main search, a
    // *zero-result* companion is the EXPENSIVE case worth caching — a retro
    // that scanned all data to prove a negative, or field-stats over a wide
    // window — so companions cache unconditionally, with the same short TTL
    // bounding staleness from late-arriving data.
    //
    // O42 exception: the trace-by-id companion opts OUT of caching an empty span
    // list at its call site. An empty trace is cheap to recompute and usually
    // means mid-ingest / unknown-id, so a cached empty would serve every later
    // viewer a stale "empty trace" — the trace analog of NAN-1027's rule. The
    // helpers below stay unconditional; the emptiness check lives in the handler.

    /// Build a deterministic cache key from a keyspace prefix and ordered
    /// components. The prefix keeps each companion's keyspace disjoint from
    /// search (`search:`) and from the others.
    ///
    /// Components are **length-prefixed**, not delimiter-joined. A naive `|`
    /// delimiter is unsafe here: nPL queries contain `|` (`ioc=x | retro`) and
    /// several callers pass free-form JSON components (`filters`, `identities`),
    /// so `["a|b","c"]` and `["a","b|c"]` would hash identically — a different
    /// request served from the wrong cache entry (false results from a SIEM).
    /// Prefixing each component with its byte length makes the boundary
    /// unambiguous regardless of content.
    ///
    /// NAN-1799: `scope` is the caller's EFFECTIVE deny-set (per-user source
    /// scope unioned with the audit gate, composed by the handler). The
    /// service injects the exclusion into the executed SQL, so the same
    /// components produce DIFFERENT results per scope — the deny-set must be
    /// part of the key or two users with different scopes collide and one is
    /// served the other's rows from cache (cross-user data leak). The
    /// deny-set is folded as ONE final component whose bytes are the
    /// length-prefixed concatenation of the sorted deny values (`BTreeSet`
    /// iteration order): it can never be confused with a caller component
    /// regardless of component count, `{"ab"}` vs `{"a","b"}` stay distinct,
    /// and an empty deny-set folds an empty component — deterministic and
    /// identical across all unrestricted callers.
    ///
    /// NAN-2219: BOTH halves of the scope are folded, as two separate final
    /// components. The artifact half selects a different prevalence read path
    /// (source-attributed aggregates vs. the source-less dictionaries), so two
    /// callers can now share a row-filter deny-set yet execute different SQL:
    /// an ordinary analyst (`{audit}` row-filter, `{}` artifact) and a genuinely
    /// audit-restricted `audit:view` holder (`{audit}` row-filter, `{audit}`
    /// artifact) collide on the row-filter half alone, and the second would be
    /// served the first's unrestricted prevalence numbers. Folding both makes
    /// the key match result identity again; the added component rotates every
    /// existing key once on deploy (a cold cache, not a correctness event).
    pub fn companion_key(prefix: &str, components: &[&[u8]], scope: &ScopeSet) -> String {
        fn fold(hasher: &mut Sha256, denied: &std::collections::BTreeSet<String>) {
            let mut bytes: Vec<u8> = Vec::new();
            for value in denied {
                bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
                bytes.extend_from_slice(value.as_bytes());
            }
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }

        let mut hasher = Sha256::new();
        for c in components {
            hasher.update((c.len() as u64).to_le_bytes());
            hasher.update(c);
        }
        fold(&mut hasher, scope.deny_set());
        fold(&mut hasher, scope.artifact_deny_set());
        // NAN-5612: a caller denied the detections dataset must never be served
        // a signals result cached for one that is not. Folded only when set,
        // so every existing key is unchanged.
        if scope.signals_denied() {
            hasher.update(b"\x00nan5612:signals_denied");
        }
        // Fable rc15 P2-1: `dataset=risk` applies the caller tenant's watchlist
        // weights, so two tenants must not share a cached risk result. Folded
        // (lowercased, like the weight lookup) only when set: dedicated keys
        // are unchanged.
        if let Some(tenant) = scope.watch_tenant() {
            let tenant = tenant.trim().to_ascii_lowercase();
            hasher.update(b"\x00rc15:watch_tenant");
            hasher.update((tenant.len() as u64).to_le_bytes());
            hasher.update(tenant.as_bytes());
        }
        format!("{}:{}", prefix, hex::encode(hasher.finalize()))
    }

    /// Fetch and decompress a cached companion response. Returns `None` on
    /// miss, connection error, or any decode failure (graceful degradation).
    pub async fn get_cached<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        let mut conn = self.conn.clone();
        let compressed: Vec<u8> = match bounded(conn.get::<_, Option<Vec<u8>>>(key)).await {
            Ok(Some(d)) => d,
            Ok(None) => {
                info!(cache_key = %key, "Companion cache MISS");
                return None;
            }
            Err(e) => {
                debug!("Companion cache GET error for {}: {}", key, e);
                return None;
            }
        };

        let compressed_len = compressed.len();
        let json_bytes = match tokio::task::spawn_blocking(move || {
            decompress_bounded(&compressed, MAX_CACHE_UNCOMPRESSED_BYTES)
        })
        .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(CacheCodecError::DecompressedTooLarge)) => {
                warn!(
                    cache_key = %key,
                    max_bytes = MAX_CACHE_UNCOMPRESSED_BYTES,
                    "Rejecting oversized compressed companion cache entry (>16 MiB uncompressed)"
                );
                return None;
            }
            Ok(Err(_)) | Err(_) => {
                warn!("Companion cache decompression error for {}", key);
                return None;
            }
        };

        match serde_json::from_slice::<T>(&json_bytes) {
            Ok(value) => {
                info!(
                    cache_key = %key,
                    compressed_kb = format_args!("{:.1}", compressed_len as f64 / 1024.0),
                    "Companion cache HIT"
                );
                Some(value)
            }
            Err(e) => {
                warn!("Companion cache deserialization error for {}: {}", key, e);
                None
            }
        }
    }

    /// Compress and store an owned companion response under `key` with the shared TTL,
    /// streaming bounded JSON+gzip inside `spawn_blocking` (Carbon #480 #4).
    pub async fn set_cached_owned<T: Serialize + Send + 'static>(&self, key: String, value: T) {
        self.set_cached_with_ttl_owned(key, value, CACHE_TTL_SECS)
            .await;
    }

    /// Compress and store an owned companion response under `key` with an explicit TTL,
    /// streaming bounded JSON+gzip inside `spawn_blocking` (Carbon #480 #4).
    pub async fn set_cached_with_ttl_owned<T: Serialize + Send + 'static>(
        &self,
        key: String,
        value: T,
        ttl_secs: u64,
    ) {
        let mut conn = self.conn.clone();
        let encoded = tokio::task::spawn_blocking(move || {
            serialize_and_compress_bounded(&value, MAX_CACHE_UNCOMPRESSED_BYTES, MAX_CACHE_SIZE)
        })
        .await;
        let (compressed, _raw_len) = match encoded {
            Ok(Ok(pair)) => pair,
            Ok(Err(CacheCodecError::RawSizeExceeded)) => {
                debug!(
                    cache_key = %key,
                    max_raw_kb = MAX_CACHE_UNCOMPRESSED_BYTES / 1024,
                    "Skipping companion cache: uncompressed JSON size exceeds 16 MiB cap"
                );
                return;
            }
            Ok(Err(CacheCodecError::CompressedSizeExceeded)) => {
                debug!(
                    cache_key = %key,
                    max_compressed_kb = MAX_CACHE_SIZE / 1024,
                    "Skipping companion cache: compressed size exceeds limit"
                );
                return;
            }
            Ok(Err(_)) | Err(_) => {
                debug!("Companion cache serialization/compression error for {}", key);
                return;
            }
        };

        let effective_ttl = ttl_secs.max(1);
        match bounded(conn.set_ex::<_, _, ()>(&key, &compressed[..], effective_ttl)).await {
            Ok(()) => {
                info!(
                    cache_key = %key,
                    ttl_secs = effective_ttl,
                    compressed_kb = format_args!("{:.1}", compressed.len() as f64 / 1024.0),
                    "Companion cache SET"
                );
            }
            Err(e) => {
                warn!("Companion cache SET error for {}: {}", key, e);
            }
        }
    }

    /// Compress and store a companion response under `key` with the shared TTL.
    pub async fn set_cached<T: Serialize>(&self, key: &str, value: &T) {
        self.set_cached_with_ttl(key, value, CACHE_TTL_SECS).await;
    }

    /// Compress and store a companion response under `key` with an explicit TTL
    /// in seconds (e.g. `60s` for hot field inventory or `3600s` for settled
    /// historical windows).
    pub async fn set_cached_with_ttl<T: Serialize>(&self, key: &str, value: &T, ttl_secs: u64) {
        let mut conn = self.conn.clone();
        let (compressed, _raw_len) = match serialize_and_compress_bounded(
            value,
            MAX_CACHE_UNCOMPRESSED_BYTES,
            MAX_CACHE_SIZE,
        ) {
            Ok(pair) => pair,
            Err(CacheCodecError::RawSizeExceeded) => {
                debug!(
                    cache_key = %key,
                    max_raw_kb = MAX_CACHE_UNCOMPRESSED_BYTES / 1024,
                    "Skipping companion cache: uncompressed JSON size exceeds 16 MiB cap"
                );
                return;
            }
            Err(CacheCodecError::CompressedSizeExceeded) => {
                debug!(
                    cache_key = %key,
                    max_compressed_kb = MAX_CACHE_SIZE / 1024,
                    "Skipping companion cache: compressed size exceeds limit"
                );
                return;
            }
            Err(_) => {
                debug!("Companion cache serialization/compression error for {}", key);
                return;
            }
        };

        let effective_ttl = ttl_secs.max(1);
        match bounded(conn.set_ex::<_, _, ()>(key, &compressed[..], effective_ttl)).await {
            Ok(()) => {
                info!(
                    cache_key = %key,
                    ttl_secs = effective_ttl,
                    compressed_kb = format_args!("{:.1}", compressed.len() as f64 / 1024.0),
                    "Companion cache SET"
                );
            }
            Err(e) => {
                warn!("Companion cache SET error for {}: {}", key, e);
            }
        }
    }

    /// Age (in whole seconds) of the cached entry under `key`, derived from its
    /// remaining Redis TTL — no timestamp is stored in the payload. Returns
    /// `None` when the key is absent (-2) or has no expiry (-1). Used to stamp
    /// the `x-nano-cache-age` response header so every view (including a
    /// shared-link follower whose client cache is cold) can show how stale a
    /// served-from-cache result is (NAN-1595).
    pub async fn age_secs(&self, key: &str) -> Option<u64> {
        self.age_secs_for_ttl(key, CACHE_TTL_SECS).await
    }

    /// Like [`Self::age_secs`], using an explicit `ttl_secs` window for entries
    /// written via [`Self::set_cached_with_ttl`].
    pub async fn age_secs_for_ttl(&self, key: &str, ttl_secs: u64) -> Option<u64> {
        let mut conn = self.conn.clone();
        let pttl_ms: i64 = bounded(conn.pttl(key)).await.ok()?;
        if pttl_ms < 0 {
            return None;
        }
        let remaining_secs = (pttl_ms as u64).div_ceil(1000);
        Some(ttl_secs.saturating_sub(remaining_secs))
    }
}

// ── Cache-transparency HTTP contract (NAN-1595) ─────────────────────────────

/// Response header: `hit` when the body was served from the cache, else `miss`.
pub const HEADER_CACHE_STATUS: &str = "x-nano-cache";
/// Response header: age in seconds of a cache `hit` (omitted on `miss`).
pub const HEADER_CACHE_AGE: &str = "x-nano-cache-age";
/// Request header: when `1`/`true`, skip the cache read and recompute live
/// (the "refresh/reset" affordance), repopulating the cache for the next caller.
pub const HEADER_CACHE_BYPASS: &str = "x-nano-cache-bypass";

/// Build the cache-status response headers for a handler result.
pub fn cache_status_headers(hit: bool, age_secs: Option<u64>) -> axum::http::HeaderMap {
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(HEADER_CACHE_STATUS),
        HeaderValue::from_static(if hit { "hit" } else { "miss" }),
    );
    if let Some(age) = age_secs {
        headers.insert(HeaderName::from_static(HEADER_CACHE_AGE), HeaderValue::from(age));
    }
    headers
}

/// Axum extractor for the `x-nano-cache-bypass` request header. `CacheBypass(true)`
/// means the caller asked for a live recompute (refresh), so the handler must
/// skip its cache read.
#[derive(Clone, Copy, Debug)]
pub struct CacheBypass(pub bool);

impl<S: Sync> axum::extract::FromRequestParts<S> for CacheBypass {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let bypass = parts
            .headers
            .get(HEADER_CACHE_BYPASS)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                let v = v.trim();
                v == "1" || v.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);
        Ok(CacheBypass(bypass))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::search::TimeRangeInput;

    fn make_response(rows: usize) -> SearchResponse {
        let results: Vec<serde_json::Value> = (0..rows)
            .map(|i| serde_json::json!({ "id": format!("row-{}", i) }))
            .collect();
        SearchResponse {
            results,
            total_count: rows as u64,
            execution_time_ms: 10,
            server_wall_ms: None,
            queue_wait_ms: None,
            fields: Vec::new(),
            generated_sql: None,
            histogram: None,
            warnings: None,
            cost_score: None,
            display_type: None,
            column_order: None,
            truncated: false,
            deep_scan: None,
        }
    }

    #[test]
    fn empty_response_is_not_cached() {
        // NAN-1027: a stale "0 hits" cached for hours/days is the worst
        // possible cache entry for a SIEM — analysts get false-clear signal.
        let resp = make_response(0);
        assert_eq!(
            skip_cache_reason(&resp),
            Some("empty result set (NAN-1027)")
        );
    }

    #[test]
    fn non_empty_response_is_cached() {
        for n in [1, 2, 3, 5, 100, MAX_CACHEABLE_ROWS] {
            let resp = make_response(n);
            assert_eq!(
                skip_cache_reason(&resp),
                None,
                "n={n} should be cacheable"
            );
        }
    }

    #[test]
    fn oversized_response_is_not_cached() {
        let resp = make_response(MAX_CACHEABLE_ROWS + 1);
        assert_eq!(
            skip_cache_reason(&resp),
            Some("result row count exceeds MAX_CACHEABLE_ROWS")
        );
    }

    #[test]
    fn cache_ttl_does_not_outlive_a_working_session() {
        // NAN-1027: live SIEM data invalidates results constantly. Cache
        // must dedupe page refreshes / shared links, not survive overnight.
        assert!(
            CACHE_TTL_SECS <= 300,
            "TTL {CACHE_TTL_SECS}s risks serving stale 'no hits' for an hour+ \
             after late-arriving data lands"
        );
    }

    #[test]
    fn cache_key_distinguishes_limit() {
        let mk = |limit: usize| SearchRequest {
            query: "foo".into(),
            time_range: TimeRangeInput {
                start: chrono::Utc::now(),
                end: chrono::Utc::now() + chrono::Duration::hours(1),
            },
            limit: Some(limit),
            offset: None,
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let scope = ScopeSet::unrestricted();
        assert_ne!(
            SearchResultCache::cache_key(&mk(1), &scope),
            SearchResultCache::cache_key(&mk(2), &scope)
        );
        assert_ne!(
            SearchResultCache::cache_key(&mk(2), &scope),
            SearchResultCache::cache_key(&mk(3), &scope)
        );
    }

    #[test]
    fn cache_key_distinguishes_dataset() {
        // NAN-1569: the same nPL string on different datasets hits different
        // physical tables, so it must NOT share a cache entry.
        // Fixed timestamps: the key now uses microsecond precision, so two
        // separate `Utc::now()` calls would differ and mask the dataset check.
        let start = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let mk = |dataset: Option<&str>| SearchRequest {
            query: "foo".into(),
            time_range: TimeRangeInput {
                start,
                end: start + chrono::Duration::hours(1),
            },
            limit: Some(100),
            offset: None,
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: dataset.map(String::from),
            deep_scan: None,
        };
        // logs (None) vs spans vs metrics are all distinct.
        let scope = ScopeSet::unrestricted();
        assert_ne!(
            SearchResultCache::cache_key(&mk(None), &scope),
            SearchResultCache::cache_key(&mk(Some("spans")), &scope)
        );
        assert_ne!(
            SearchResultCache::cache_key(&mk(Some("spans")), &scope),
            SearchResultCache::cache_key(&mk(Some("metrics")), &scope)
        );
        // None and the explicit "logs" default collapse to the same key (byte-identical).
        assert_eq!(
            SearchResultCache::cache_key(&mk(None), &scope),
            SearchResultCache::cache_key(&mk(Some("logs")), &scope)
        );
    }

    #[test]
    fn companion_key_isolates_watch_tenants_and_folds_case() {
        let base = ScopeSet::unrestricted();
        let acme = ScopeSet::unrestricted().with_watch_tenant(Some("Acme".into()));
        let acme_lower = ScopeSet::unrestricted().with_watch_tenant(Some("acme".into()));
        let other = ScopeSet::unrestricted().with_watch_tenant(Some("other".into()));
        let key = |s: &ScopeSet| SearchResultCache::companion_key("search", &[b"q"], s);
        assert_ne!(key(&base), key(&acme), "a tenant never reads the dedicated entry");
        assert_ne!(key(&acme), key(&other), "two tenants never share an entry");
        assert_eq!(key(&acme), key(&acme_lower), "tenant:Acme == tenant:acme");
    }

    #[test]
        fn companion_key_is_deterministic_and_keyspace_isolated() {
        let scope = ScopeSet::unrestricted();

        // NAN-1593: same prefix + same components → identical key.
        let a = SearchResultCache::companion_key("retro", &[b"ioc=1.2.3.4", b"100", b"200"], &scope);
        let b = SearchResultCache::companion_key("retro", &[b"ioc=1.2.3.4", b"100", b"200"], &scope);
        assert_eq!(a, b);

        // A changed component → different key.
        let c = SearchResultCache::companion_key("retro", &[b"ioc=1.2.3.4", b"100", b"201"], &scope);
        assert_ne!(a, c);

        // Different keyspace prefixes never collide, even with identical
        // components — retro / field-stats / search stay disjoint.
        let retro = SearchResultCache::companion_key("retro", &[b"q", b"t"], &scope);
        let fstats = SearchResultCache::companion_key("fstats", &[b"q", b"t"], &scope);
        assert_ne!(retro, fstats);
        assert!(retro.starts_with("retro:"));
        assert!(fstats.starts_with("fstats:"));

        // Component boundaries are unambiguous: ["ab","c"] != ["a","bc"].
        assert_ne!(
            SearchResultCache::companion_key("x", &[b"ab", b"c"], &scope),
            SearchResultCache::companion_key("x", &[b"a", b"bc"], &scope),
        );

        // Poisoning regression: a `|` inside a component (nPL queries contain
        // pipes) must NOT shift the boundary. With a naive `|`-delimiter join
        // these two would hash identically — a different query served from the
        // wrong cache entry. Length-prefixing keeps them distinct.
        assert_ne!(
            SearchResultCache::companion_key("retro", &[b"ioc=x | retro", b"100"], &scope),
            SearchResultCache::companion_key("retro", &[b"ioc=x", b" retro|100"], &scope),
        );
    }

    fn scope_of(items: &[&str]) -> ScopeSet {
        ScopeSet::from_denied(items.iter().map(|s| s.to_string()).collect())
    }

    /// NAN-1799: the effective deny-set is part of result identity. Two users
    /// whose scopes differ must NEVER share a cache entry — the service
    /// injects the exclusion into the executed SQL, so a shared key would
    /// serve one user the other's rows (cross-user data leak).
    #[test]
    fn cache_key_and_companion_key_distinguish_deny_sets() {
        // Fixed timestamps so the request is byte-identical across calls.
        let start = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let mk = || SearchRequest {
            query: "error | stats count by src_ip".into(),
            time_range: TimeRangeInput {
                start,
                end: start + chrono::Duration::hours(1),
            },
            limit: Some(100),
            offset: None,
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        let unrestricted = ScopeSet::unrestricted();
        let audit_only = scope_of(&["audit"]);
        let audit_insider = scope_of(&["audit", "insider"]);

        // cache_key: all three scopes produce pairwise-distinct keys.
        let k_unrestricted = SearchResultCache::cache_key(&mk(), &unrestricted);
        let k_audit = SearchResultCache::cache_key(&mk(), &audit_only);
        let k_audit_insider = SearchResultCache::cache_key(&mk(), &audit_insider);
        assert_ne!(k_unrestricted, k_audit);
        assert_ne!(k_unrestricted, k_audit_insider);
        assert_ne!(k_audit, k_audit_insider);

        // companion_key: same pairwise distinction on identical components.
        let comps: &[&[u8]] = &[b"error", b"100", b"200"];
        let c_unrestricted = SearchResultCache::companion_key("fstats", comps, &unrestricted);
        let c_audit = SearchResultCache::companion_key("fstats", comps, &audit_only);
        let c_audit_insider = SearchResultCache::companion_key("fstats", comps, &audit_insider);
        assert_ne!(c_unrestricted, c_audit);
        assert_ne!(c_unrestricted, c_audit_insider);
        assert_ne!(c_audit, c_audit_insider);

        // Empty deny-set is stable: the same request + unrestricted scope is
        // unaffected relative to itself (deterministic key, so all
        // unrestricted callers — today's admin behavior — still share one
        // entry). `from_denied(∅)` and `unrestricted()` are the same scope.
        assert_eq!(
            k_unrestricted,
            SearchResultCache::cache_key(&mk(), &ScopeSet::unrestricted())
        );
        assert_eq!(
            k_unrestricted,
            SearchResultCache::cache_key(&mk(), &ScopeSet::from_denied(Default::default()))
        );
        assert_eq!(
            c_unrestricted,
            SearchResultCache::companion_key("fstats", comps, &ScopeSet::unrestricted())
        );

        // Deny-value boundaries are unambiguous inside the fold:
        // {"ab"} must not collide with {"a","b"}.
        assert_ne!(
            SearchResultCache::companion_key("x", &[b"q"], &scope_of(&["ab"])),
            SearchResultCache::companion_key("x", &[b"q"], &scope_of(&["a", "b"])),
        );
    }

    /// NAN-2219: two callers can now share a ROW-FILTER deny-set while
    /// differing in the artifact half, and the artifact half selects a
    /// different prevalence read path. They must not share a cache entry.
    ///
    /// * an ordinary analyst — no per-source grants restricting them, no
    ///   `audit:view` → row `{audit}`, artifact `{}`;
    /// * a principal whose tenant registered `audit` in
    ///   `restricted_source_types` and who holds `audit:view` → row `{audit}`,
    ///   artifact `{audit}`.
    #[test]
    fn cache_key_distinguishes_scopes_that_share_only_the_row_filter_half() {
        let start = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let request = SearchRequest {
            query: "* | prevalence enrich=true".into(),
            time_range: TimeRangeInput {
                start,
                end: start + chrono::Duration::hours(1),
            },
            limit: Some(100),
            offset: None,
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        let analyst = nanosiem_core::auth::compose_viewer_scope(&ScopeSet::unrestricted(), false);
        let audit_restricted =
            nanosiem_core::auth::compose_viewer_scope(&scope_of(&["audit"]), true);

        // Precondition: the row-filter halves really do collide.
        assert_eq!(analyst.deny_set(), audit_restricted.deny_set());
        assert_ne!(
            analyst.artifact_deny_set(),
            audit_restricted.artifact_deny_set()
        );

        assert_ne!(
            SearchResultCache::cache_key(&request, &analyst),
            SearchResultCache::cache_key(&request, &audit_restricted),
        );
        let comps: &[&[u8]] = &[b"error"];
        assert_ne!(
            SearchResultCache::companion_key("fstats", comps, &analyst),
            SearchResultCache::companion_key("fstats", comps, &audit_restricted),
        );
    }

    #[test]
    fn carbon_480_decompress_bounded_rejects_gzip_bomb() {
        // Compress 17 MiB of zeros (compresses ~1000:1 with best compression!) -> must reject at 16 MiB + 1.
        let bomb_raw = vec![0u8; MAX_CACHE_UNCOMPRESSED_BYTES + 1024 * 1024];
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&bomb_raw).unwrap();
        let compressed = enc.finish().unwrap();
        assert!(
            compressed.len() < 256 * 1024,
            "sanity: bomb should be tiny compressed ({} bytes)",
            compressed.len()
        );

        let err = decompress_bounded(&compressed, MAX_CACHE_UNCOMPRESSED_BYTES).unwrap_err();
        assert_eq!(err, CacheCodecError::DecompressedTooLarge);

        // Payload right under the cap decompresses cleanly.
        let ok_raw = b"{\"ok\":true}".to_vec();
        let mut enc_ok = GzEncoder::new(Vec::new(), Compression::fast());
        enc_ok.write_all(&ok_raw).unwrap();
        let comp_ok = enc_ok.finish().unwrap();
        assert_eq!(
            decompress_bounded(&comp_ok, MAX_CACHE_UNCOMPRESSED_BYTES).unwrap(),
            ok_raw
        );
    }

    #[test]
    fn carbon_480_serialize_and_compress_bounded_enforces_raw_and_compressed_caps_without_clone() {
        // 1. Borrowing CachedSearchResponseRef strips server_wall_ms & queue_wait_ms while
        //    preserving every other SearchResponse field identically.
        let mut resp = make_response(3);
        resp.server_wall_ms = Some(999);
        resp.queue_wait_ms = Some(42);
        resp.cost_score = Some(7);
        resp.column_order = Some(vec!["id".to_string()]);

        let (compressed, raw_len) = serialize_and_compress_bounded(
            &CachedSearchResponseRef::from(&resp),
            MAX_CACHE_UNCOMPRESSED_BYTES,
            MAX_CACHE_SIZE,
        )
        .unwrap();
        assert!(raw_len > 0 && compressed.len() <= MAX_CACHE_SIZE);
        let decompressed = decompress_bounded(&compressed, MAX_CACHE_UNCOMPRESSED_BYTES).unwrap();
        let roundtrip: SearchResponse = serde_json::from_slice(&decompressed).unwrap();
        assert_eq!(roundtrip.results, resp.results);
        assert_eq!(roundtrip.total_count, 3);
        assert_eq!(roundtrip.execution_time_ms, 10);
        assert_eq!(roundtrip.cost_score, Some(7));
        assert_eq!(roundtrip.column_order, Some(vec!["id".to_string()]));
        assert_eq!(roundtrip.server_wall_ms, None);
        assert_eq!(roundtrip.queue_wait_ms, None);

        // 2. Raw JSON size > cap aborts cleanly with RawSizeExceeded.
        let big_str = "A".repeat(2048);
        let err_raw = serialize_and_compress_bounded(&big_str, 1024, MAX_CACHE_SIZE).unwrap_err();
        assert_eq!(err_raw, CacheCodecError::RawSizeExceeded);

        // 3. Compressed size > cap aborts cleanly with CompressedSizeExceeded.
        let err_comp =
            serialize_and_compress_bounded(&big_str, MAX_CACHE_UNCOMPRESSED_BYTES, 8).unwrap_err();
        assert_eq!(err_comp, CacheCodecError::CompressedSizeExceeded);
    }

    #[test]
    fn fable_p1_7_uncacheable_warnings_block_degraded_and_partial_cache_writes() {
        use nanosiem_core::search::QueryWarningOutput;

        let mk_warn = |code: &str| QueryWarningOutput {
            severity: "warning".to_string(),
            code: code.to_string(),
            message: format!("msg for {code}"),
            suggestion: None,
            impact: None,
        };

        assert!(!response_has_uncacheable_warnings(None));
        assert!(!response_has_uncacheable_warnings(Some(&[])));
        for benign in [
            "AUTO_SORT_APPLIED",
            "STATS_NO_IMPLICIT_SORT",
            "OCSF_ACTION_COLUMN",
            "OCSF_EXT_REMAPPED",
            "PREVALENCE_SKIPPED_SCOPE",
        ] {
            let ws = vec![mk_warn(benign)];
            assert!(
                !response_has_uncacheable_warnings(Some(&ws)),
                "benign info warning `{benign}` must remain cacheable"
            );
            let mut resp = make_response(2);
            resp.warnings = Some(ws);
            assert_eq!(skip_cache_reason(&resp), None);
        }

        for uncacheable in [
            "PARTIAL_RESULTS_DEGRADED",
            "HISTOGRAM_PARTIAL",
            "JOIN_SUBSEARCH_TRUNCATED",
            "PREVALENCE_UNAVAILABLE",
            "ENRICHMENT_DEGRADED",
            "LOOKUP_UNAVAILABLE",
            "RESOLVE_IDENTITY_UNAVAILABLE",
            "AI_PIPE_ERROR",
            "CUSTOM_PARTIAL_TIMEOUT",
            "cold_tier_degraded",
        ] {
            let ws = vec![mk_warn(uncacheable)];
            assert!(
                response_has_uncacheable_warnings(Some(&ws)),
                "degraded/partial warning `{uncacheable}` must skip caching"
            );
            let mut resp = make_response(2);
            resp.warnings = Some(ws);
            assert!(
                skip_cache_reason(&resp).is_some(),
                "skip_cache_reason must reject response with `{uncacheable}`"
            );
        }
    }
}

#[cfg(test)]
#[path = "cache_identity_tests.rs"]
mod cache_identity_tests;

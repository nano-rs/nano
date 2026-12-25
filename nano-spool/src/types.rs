// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared canonical contracts across `ingest`, `storage`, and `query`.
//! Keep this file stable so parallel modules compile cleanly together.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Milliseconds in one UTC calendar day (`86_400_000`).
pub const MS_PER_DAY: i64 = 86_400_000;

/// Compute the UTC calendar day bucket (`event_time_ms.div_euclid(MS_PER_DAY)`).
/// Uses Euclidean division so pre-1970 negative timestamps floor cleanly to negative days.
#[inline]
pub fn utc_day_bucket(event_time_ms: i64) -> i32 {
    event_time_ms
        .div_euclid(MS_PER_DAY)
        .clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Default maximum future timestamp skew tolerated before clamping (`+15 minutes`).
pub const DEFAULT_MAX_FUTURE_SKEW_MS: i64 = 15 * 60 * 1_000;
/// Default maximum past timestamp skew tolerated before clamping (`-365 days`).
pub const DEFAULT_MAX_PAST_SKEW_MS: i64 = 365 * MS_PER_DAY;
/// Default per-event wire payload size limit (`1 MiB`).
pub const DEFAULT_MAX_EVENT_BYTES: usize = 1_048_576;
/// Default maximum byte size for `raw_data` (or oversized `message`) before safe UTF-8 truncation (`256 KiB`).
pub const DEFAULT_MAX_RAW_DATA_BYTES: usize = 262_144;

/// Configurable dirty-data guardrails enforced by [`crate::ingest::ParserRegistry`] and the HTTP front door.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyDataPolicy {
    /// Maximum allowed positive event-time skew ahead of `ingest_time_ms` (default `+15m`).
    pub max_future_skew_ms: i64,
    /// Maximum allowed negative event-time skew behind `ingest_time_ms` (default `-365d`).
    pub max_past_skew_ms: i64,
    /// Maximum accepted single-event wire payload size in bytes (default `1 MiB`; `0` disables).
    pub max_event_bytes: usize,
    /// Maximum accepted `raw_data` / `message` byte length before valid-UTF-8 truncation
    /// (default `256 KiB`; `0` disables).
    pub max_raw_data_bytes: usize,
}

impl Default for DirtyDataPolicy {
    fn default() -> Self {
        Self {
            max_future_skew_ms: DEFAULT_MAX_FUTURE_SKEW_MS,
            max_past_skew_ms: DEFAULT_MAX_PAST_SKEW_MS,
            max_event_bytes: DEFAULT_MAX_EVENT_BYTES,
            max_raw_data_bytes: DEFAULT_MAX_RAW_DATA_BYTES,
        }
    }
}

/// Supported OCSF schema versions (extensible to 2.1, 3.0, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OcsfVersion {
    V1_8,
    V1_9,
    V1_10,
    V2_0,
}

impl OcsfVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::V1_8 => "1.8.0",
            Self::V1_9 => "1.9.0",
            Self::V1_10 => "1.10.0",
            Self::V2_0 => "2.0.0",
        }
    }

    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim().trim_start_matches(['v', 'V']);
        let mut parts = trimmed.split('.');
        if let Some(major) = parts.next().and_then(|p| p.parse::<u32>().ok()) {
            let minor = parts
                .next()
                .and_then(|p| {
                    let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse::<u32>().ok()
                })
                .unwrap_or(0);
            if major >= 2 {
                return Self::V2_0;
            }
            if major == 1 {
                return match minor {
                    0..=8 => Self::V1_8,
                    9 => Self::V1_9,
                    _ => Self::V1_10,
                };
            }
        }
        Self::V1_10
    }

    pub fn to_u16(&self) -> u16 {
        match self {
            Self::V1_8 => 108,
            Self::V1_9 => 109,
            Self::V1_10 => 110,
            Self::V2_0 => 200,
        }
    }

    pub fn from_u16(v: u16) -> Self {
        match v {
            108 => Self::V1_8,
            109 => Self::V1_9,
            110 => Self::V1_10,
            200 => Self::V2_0,
            _ => Self::V1_9,
        }
    }
}

/// Internal transient metadata key stamped on `OcsfRecord::payload["metadata"]` between ingest
/// authentication and storage segment flush so multi-tenant boundaries survive without altering
/// `OcsfRecord`'s wire/WAL struct layout. Always stripped before segment serialization.
pub const INTERNAL_TENANT_META_KEY: &str = "_nano_tenant_id";

/// Trusted `unmapped` marker stamped on events accepted through `POST /v1/direct-ocsf` AFTER
/// client-supplied `unmapped._nano_*` keys have been stripped. Protects already-normalized direct
/// OCSF events (especially Base Events with `class_uid == 0`) from destructive VRL back-parse /
/// reparse and distinguishes healthy direct Base Events from unparsed passthrough in parser health.
pub const INTERNAL_DIRECT_OCSF_UNMAPPED_KEY: &str = "_nano_direct_ocsf";

/// Returns `true` when `payload` carries the trusted `unmapped._nano_direct_ocsf == true` marker.
#[inline]
pub fn is_direct_ocsf_marked_payload(payload: &Value) -> bool {
    payload
        .get("unmapped")
        .and_then(Value::as_object)
        .and_then(|u| u.get(INTERNAL_DIRECT_OCSF_UNMAPPED_KEY))
        .and_then(Value::as_bool)
        == Some(true)
}

/// Canonical normalized OCSF event moving from `ingest` -> `storage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfRecord {
    /// Self-routing RFC 9562 UUIDv8 encoding `(event_time_ms | class_slot | shard+seq+rand)`.
    pub id: [u8; 16],
    /// Event timestamp in milliseconds since Unix epoch (used for partitioning & UUIDv8).
    pub event_time_ms: i64,
    /// Server ingest timestamp in milliseconds since Unix epoch.
    pub ingest_time_ms: i64,
    /// OCSF class_uid (0 = unknown/unparsed Base Event fallback).
    pub class_uid: u32,
    /// OCSF version of this payload's field layout.
    pub ocsf_version: OcsfVersion,
    /// Compact numeric source_type identifier for fail-closed RBAC & sorting.
    pub source_type_id: u16,
    /// Human-readable parser / source_type name (e.g. "windows_event_ocsf").
    pub source_type: String,
    /// Complete nested OCSF JSON object (including arrays-of-structs & `unmapped`).
    pub payload: Value,
    /// Original wire byte size for honest wire-basis compression accounting.
    pub wire_bytes: usize,
    /// Tier-0 ingest-stamped matched rule IDs.
    pub matched_rule_ids: Vec<u32>,
}

impl OcsfRecord {
    /// Re-mint the UUIDv8 routing bits of [`Self::id`] when ingest mutated `event_time_ms` or
    /// `class_uid` after the id was minted (row-expand P0, 2026-12-05). A stale id routes a
    /// point lookup to the wrong `(class, time)` and forces a full-store scan. The 62-bit
    /// `shard+seq+rand` tail is preserved (uniqueness unchanged); `metadata.uid` is updated
    /// only when it mirrored the old id. Returns `true` when the id changed. Non-UUIDv8 ids
    /// (externally supplied) are left untouched.
    pub fn remint_id_if_routing_stale(&mut self) -> bool {
        let Some(routing) = decode_uuidv8(&self.id) else {
            return false;
        };
        let want_ts = (self.event_time_ms.max(0) as u64 & 0x0000_FFFF_FFFF_FFFF) as i64;
        let want_slot = class_uid_to_slot(self.class_uid) & 0x0FFF;
        if routing.event_time_ms == want_ts && routing.class_slot == want_slot {
            return false;
        }
        let old_uid = uuid::Uuid::from_bytes(self.id).to_string();
        self.id = remint_uuidv8_routing(&self.id, self.event_time_ms, self.class_uid);
        let new_uid = uuid::Uuid::from_bytes(self.id).to_string();
        if let Some(md) = self
            .payload
            .as_object_mut()
            .and_then(|o| o.get_mut("metadata"))
            .and_then(Value::as_object_mut)
        {
            if md.get("uid").and_then(Value::as_str) == Some(old_uid.as_str()) {
                md.insert("uid".to_string(), Value::String(new_uid));
            }
        }
        true
    }

    /// Authoritatively stamp `tenant_id` into `payload["metadata"]["_nano_tenant_id"]`, overwriting
    /// any caller-supplied value. Ensures `payload` is a JSON object with a `metadata` object;
    /// removes `_nano_tenant_id` when `tenant_id` is empty or `"default"`.
    pub fn stamp_authoritative_tenant_id(&mut self, tenant_id: &str) {
        if !self.payload.is_object() {
            self.payload = Value::Object(serde_json::Map::new());
        }
        let Some(root) = self.payload.as_object_mut() else {
            return;
        };
        let meta_val = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if !meta_val.is_object() {
            *meta_val = Value::Object(serde_json::Map::new());
        }
        let Some(meta) = meta_val.as_object_mut() else {
            return;
        };
        let trimmed = tenant_id.trim();
        if trimmed.is_empty() || trimmed == "default" {
            meta.remove(INTERNAL_TENANT_META_KEY);
        } else {
            meta.insert(
                INTERNAL_TENANT_META_KEY.to_string(),
                Value::String(trimmed.to_string()),
            );
        }
    }

    /// Read the authoritative tenant ID stamped on `payload["metadata"]["_nano_tenant_id"]`,
    /// trimmed, falling back to `"default"` if absent or empty.
    pub fn authoritative_tenant_id(&self) -> String {
        self.payload
            .pointer("/metadata/_nano_tenant_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string()
    }

    /// Remove the internal `_nano_tenant_id` marker from `payload["metadata"]` before segment
    /// serialization so customer OCSF JSON remains completely clean.
    pub fn strip_internal_tenant_id(&mut self) {
        if let Some(meta) = self
            .payload
            .as_object_mut()
            .and_then(|root| root.get_mut("metadata"))
            .and_then(Value::as_object_mut)
        {
            meta.remove(INTERNAL_TENANT_META_KEY);
        }
    }
}

/// Per-stripe row visibility mask (`1` = visible, `0` = hidden).
///
/// Compact bitset representation (`1 bit / row` ≈ `8 KiB` for a 65k-row stripe)
/// so row-level RBAC / `class_uid = 2004` provenance filtering runs directly in
/// Gear-1 / Gear-2 stripe evaluation without rewriting `.seg` files to RAM or `/tmp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StripeRowMask {
    /// Every row in this stripe is visible.
    AllVisible,
    /// Zero rows in this stripe are visible (skip stripe with 0 column reads).
    AllHidden,
    /// Compact bitset (`words[r >> 6] & (1u64 << (r & 63)) != 0` iff row `r` is visible).
    Bitset {
        words: Vec<u64>,
        row_count: u32,
        visible_count: u32,
    },
}

impl StripeRowMask {
    /// Build a compact [`StripeRowMask`] from a per-row boolean slice, auto-collapsing
    /// all-true / all-false stripes to [`Self::AllVisible`] / [`Self::AllHidden`].
    pub fn from_bools(bits: &[bool]) -> Self {
        let row_count = bits.len();
        if row_count == 0 {
            return Self::AllHidden;
        }
        let mut words = vec![0u64; row_count.div_ceil(64)];
        let mut visible_count: u32 = 0;
        for (i, &vis) in bits.iter().enumerate() {
            if vis {
                words[i >> 6] |= 1u64 << (i & 63);
                visible_count = visible_count.saturating_add(1);
            }
        }
        if visible_count == 0 {
            Self::AllHidden
        } else if visible_count as usize == row_count {
            Self::AllVisible
        } else {
            Self::Bitset {
                words,
                row_count: row_count as u32,
                visible_count,
            }
        }
    }

    /// Fail-closed row visibility check (`false` for any out-of-bounds `row_idx`).
    #[inline]
    pub fn is_visible(&self, row_idx: u32) -> bool {
        match self {
            Self::AllVisible => true,
            Self::AllHidden => false,
            Self::Bitset {
                words, row_count, ..
            } => {
                if row_idx >= *row_count {
                    return false;
                }
                let w = (row_idx as usize) >> 6;
                let b = (row_idx as usize) & 63;
                words.get(w).is_some_and(|word| (word & (1u64 << b)) != 0)
            }
        }
    }

    /// Return `None` if every row is visible, `Some(vec![])` if all hidden, or the
    /// sorted stripe-local visible row indices (`0..row_count`) for partial bitsets.
    pub fn visible_row_indices(&self, row_count: u32) -> Option<Vec<u32>> {
        match self {
            Self::AllVisible => None,
            Self::AllHidden => Some(Vec::new()),
            Self::Bitset {
                words,
                row_count: mask_rows,
                visible_count,
            } => {
                let limit = row_count.min(*mask_rows) as usize;
                let mut out = Vec::with_capacity((*visible_count as usize).min(limit));
                for (w_idx, &word_init) in words.iter().enumerate() {
                    let base = w_idx << 6;
                    if base >= limit {
                        break;
                    }
                    let mut word = word_init;
                    while word != 0 {
                        let tz = word.trailing_zeros() as usize;
                        let r = base + tz;
                        if r >= limit {
                            break;
                        }
                        out.push(r as u32);
                        word &= word - 1;
                    }
                }
                Some(out)
            }
        }
    }

    /// Approximate heap footprint in bytes (for bounded cache accounting).
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::AllVisible | Self::AllHidden => 0,
            Self::Bitset { words, .. } => words.capacity().saturating_mul(std::mem::size_of::<u64>()),
        }
    }
}

/// Content-verified per-segment row visibility mask across all stripes of a `.seg` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentRowMask {
    pub stripes: Vec<StripeRowMask>,
    pub visible_rows: u64,
    /// Optional cached set of non-internal scalar column names & array paths verified to have
    /// at least one present value on a visible row in this segment. Used by `select_all_fields`
    /// schema discovery across Gear-1, Gear-2 DuckDB, federated, packfile, and pushdown paths so
    /// denied-only column names NEVER leak (even under `| fillnull`) while preserving empty
    /// user-synthesized `| eval` / `| rename` columns.
    pub visible_columns: Option<std::sync::Arc<std::collections::HashSet<String>>>,
}

impl SegmentRowMask {
    /// Fail-closed stripe mask lookup (out-of-bounds stripe index returns [`StripeRowMask::AllHidden`]).
    #[inline]
    pub fn stripe(&self, stripe_idx: u32) -> &StripeRowMask {
        static ALL_HIDDEN: StripeRowMask = StripeRowMask::AllHidden;
        self.stripes.get(stripe_idx as usize).unwrap_or(&ALL_HIDDEN)
    }

    /// Fail-closed row visibility check for `(stripe_idx, local_row)`.
    #[inline]
    pub fn is_row_visible(&self, stripe_idx: u32, local_row: u32) -> bool {
        self.stripe(stripe_idx).is_visible(local_row)
    }

    /// Approximate heap footprint in bytes.
    pub fn estimated_heap_bytes(&self) -> usize {
        let cols_bytes = self
            .visible_columns
            .as_ref()
            .map(|cs| {
                cs.capacity()
                    .saturating_mul(std::mem::size_of::<String>())
                    .saturating_add(cs.iter().map(|s| s.capacity()).sum::<usize>())
            })
            .unwrap_or(0);
        self.stripes
            .capacity()
            .saturating_mul(std::mem::size_of::<StripeRowMask>())
            .saturating_add(
                self.stripes
                    .iter()
                    .map(StripeRowMask::estimated_heap_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(cols_bytes)
    }
}

/// Content-addressed map of per-segment row masks keyed by `segment_id` and verified
/// against `(file_len, sha256)` on lookup so stale masks can never apply to a different file.
pub type SegmentRowMaskMap =
    std::collections::HashMap<String, (u64, [u8; 32], std::sync::Arc<SegmentRowMask>)>;

/// Logical RBAC scope enforced fail-closed across Gear-1, Gear-2, packfiles, and UUID fetches.
///
/// Security (`C8`):
/// - Trusted internal/admin callers MUST construct unrestricted scopes explicitly via
///   [`RbacScope::unrestricted`].
/// - Untrusted/external request surfaces MUST validate via [`RbacScope::from_untrusted_request`],
///   [`RbacScope::from_untrusted_json`], or [`RbacScope::validate_untrusted`] (which reject missing
///   or blank `tenant_id` fail-closed instead of silently treating `{}` as unrestricted).
/// - Use [`RbacScope::deny_all`] as a safe fail-closed sentinel that rejects every tenant and
///   every `source_type_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacScope {
    /// Mandatory tenant boundary when `Some`; mismatch (or empty string) rejects fail-closed.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Explicit fail-closed allow-list when `Some`: ONLY listed `source_type_id`s are permitted.
    #[serde(default)]
    pub allowed_source_type_ids: Option<Vec<u16>>,
    /// Explicit deny-list applied on top of any allow-list.
    #[serde(default)]
    pub denied_source_type_ids: Vec<u16>,
    /// Optional per-segment row-level visibility masks (e.g. `class_uid = 2004` origin provenance)
    /// enforced in-place during Gear-1 / Gear-2 stripe evaluation and Tier-A header counts without
    /// rewriting `.seg` files. Never deserialized from untrusted wire JSON.
    #[serde(skip)]
    pub segment_row_masks: Option<std::sync::Arc<SegmentRowMaskMap>>,
}

impl RbacScope {
    /// Unrestricted admin scope (no tenant filter, all sources permitted).
    /// Only for trusted internal/admin callers.
    pub fn unrestricted() -> Self {
        Self::default()
    }

    /// Fail-closed deny-all scope rejecting EVERY tenant (including `""` and `"default"`)
    /// and EVERY `source_type_id`. Survives JSON serialization/deserialization fail-closed.
    pub fn deny_all() -> Self {
        Self {
            tenant_id: Some(String::new()),
            allowed_source_type_ids: Some(Vec::new()),
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        }
    }

    /// Fail-closed constructor for untrusted/external requests: requires a non-empty,
    /// control-character-free `tenant_id`.
    pub fn from_untrusted_request(
        tenant_id: Option<&str>,
        allowed_source_type_ids: Option<Vec<u16>>,
        denied_source_type_ids: Vec<u16>,
    ) -> Result<Self, &'static str> {
        let Some(raw) = tenant_id else {
            return Err("untrusted RBAC scope missing required tenant_id");
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("untrusted RBAC scope tenant_id cannot be empty");
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err("untrusted RBAC scope tenant_id contains invalid control characters");
        }
        Ok(Self {
            tenant_id: Some(trimmed.to_string()),
            allowed_source_type_ids,
            denied_source_type_ids,
            segment_row_masks: None,
        })
    }

    /// Validate an already-deserialized [`RbacScope`] arriving from an untrusted caller
    /// so `{}` / `{"tenant_id": null}` / `{"tenant_id": ""}` fail closed instead of
    /// silently becoming unrestricted.
    pub fn validate_untrusted(self) -> Result<Self, &'static str> {
        Self::from_untrusted_request(
            self.tenant_id.as_deref(),
            self.allowed_source_type_ids,
            self.denied_source_type_ids,
        )
    }

    /// Deserialize and fail-closed validate an untrusted JSON [`RbacScope`] payload.
    pub fn from_untrusted_json(raw: &str) -> Result<Self, &'static str> {
        let parsed: Self = serde_json::from_str(raw).map_err(|_| "invalid RBAC scope JSON")?;
        parsed.validate_untrusted()
    }

    /// Fail-closed tenant + explicit source_type allow-list scope.
    pub fn for_tenant_allowlist(tenant_id: impl Into<String>, allowed: Vec<u16>) -> Self {
        Self {
            tenant_id: Some(tenant_id.into()),
            allowed_source_type_ids: Some(allowed),
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        }
    }

    /// Attach content-verified per-segment row visibility masks to this scope (clearing if empty).
    pub fn set_segment_row_masks(&mut self, masks: SegmentRowMaskMap) {
        self.segment_row_masks = if masks.is_empty() {
            None
        } else {
            Some(std::sync::Arc::new(masks))
        };
    }

    /// Builder variant of [`Self::set_segment_row_masks`].
    pub fn with_segment_row_masks(mut self, masks: SegmentRowMaskMap) -> Self {
        self.set_segment_row_masks(masks);
        self
    }

    /// Look up the content-verified [`SegmentRowMask`] for `(segment_id, file_len, sha256)`.
    ///
    /// Fail-closed defense-in-depth: if `segment_id` is registered in `segment_row_masks` but
    /// `file_len` or `sha256` does not match the expected content identity, returns an all-hidden
    /// [`SegmentRowMask`] (0 visible rows, empty stripes -> `StripeRowMask::AllHidden`, empty
    /// visible columns) rather than `None` ("unmasked").
    #[inline]
    pub fn segment_row_mask(
        &self,
        segment_id: &str,
        file_len: u64,
        sha256: [u8; 32],
    ) -> Option<&std::sync::Arc<SegmentRowMask>> {
        static ALL_HIDDEN_MASK: std::sync::LazyLock<std::sync::Arc<SegmentRowMask>> =
            std::sync::LazyLock::new(|| {
                std::sync::Arc::new(SegmentRowMask {
                    stripes: Vec::new(),
                    visible_rows: 0,
                    visible_columns: Some(std::sync::Arc::new(std::collections::HashSet::new())),
                })
            });
        let map = self.segment_row_masks.as_deref()?;
        let (expected_len, expected_sha, mask) = map.get(segment_id)?;
        if *expected_len == file_len && *expected_sha == sha256 {
            Some(mask)
        } else {
            Some(&*ALL_HIDDEN_MASK)
        }
    }

    /// True if a content-verified row mask is active for `(segment_id, file_len, sha256)`.
    #[inline]
    pub fn has_segment_row_mask(
        &self,
        segment_id: &str,
        file_len: u64,
        sha256: [u8; 32],
    ) -> bool {
        self.segment_row_mask(segment_id, file_len, sha256).is_some()
    }

    /// Return the validated non-empty tenant boundary, failing closed if absent or blank.
    pub fn require_tenant(&self) -> Result<&str, &'static str> {
        let Some(raw) = self.tenant_id.as_deref() else {
            return Err("RBAC scope is missing required tenant_id");
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("RBAC scope has empty tenant_id");
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err("RBAC scope tenant_id contains invalid control characters");
        }
        Ok(trimmed)
    }

    /// True ONLY when no tenant boundary, source allow-list, source deny-list, or row mask is set.
    pub fn is_unrestricted(&self) -> bool {
        self.tenant_id.is_none()
            && self.allowed_source_type_ids.is_none()
            && self.denied_source_type_ids.is_empty()
            && self.segment_row_masks.is_none()
    }

    /// True if any source-level restriction (allow-list or deny-list) is active.
    pub fn is_source_restricted(&self) -> bool {
        self.allowed_source_type_ids.is_some() || !self.denied_source_type_ids.is_empty()
    }

    /// Fail-closed tenant match check (ASCII case-insensitive so normalized lowercase
    /// `"acme"` matches `"Acme"`, while still rejecting leading/trailing whitespace or blanks).
    ///
    /// An empty or whitespace-only `self.tenant_id` (e.g. `Some("")` or [`RbacScope::deny_all`])
    /// ALWAYS returns `false`, even against an empty candidate `tenant_id`.
    pub fn allows_tenant(&self, tenant_id: &str) -> bool {
        match &self.tenant_id {
            Some(expected) => {
                !expected.trim().is_empty()
                    && !tenant_id.trim().is_empty()
                    && expected.eq_ignore_ascii_case(tenant_id)
            }
            None => true,
        }
    }

    /// Fail-closed per-row `source_type_id` check.
    pub fn allows(&self, source_type_id: u16) -> bool {
        if let Some(allowed) = &self.allowed_source_type_ids {
            if !allowed.contains(&source_type_id) {
                return false;
            }
        }
        !self.denied_source_type_ids.contains(&source_type_id)
    }

    /// Fail-closed segment/packfile check: denies on tenant mismatch, denies if segment has
    /// empty `source_type_ids` while any source restriction is active, and requires at least
    /// one permitted `source_type_id`.
    pub fn allows_segment(&self, tenant_id: &str, seg_source_type_ids: &[u16]) -> bool {
        if !self.allows_tenant(tenant_id) {
            return false;
        }
        if seg_source_type_ids.is_empty() {
            return !self.is_source_restricted();
        }
        seg_source_type_ids.iter().any(|&id| self.allows(id))
    }
}

/// Segment-level enrichment provenance stored ONCE per segment header (~0.001 B/ev vs
/// repeating `bundle_sha256` / `grant_revision` inside `enrichments[]` on every row!).
/// Implements the `NAN-4168` ingest-only entitlement rule cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichmentProvenanceEntry {
    pub feed_id: String,
    pub snapshot_sha256: String,
    pub revision: String,
    pub enriched_at_ms: i64,
}

/// High-level metadata for one immutable `OCSF-Seg v1` segment file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub segment_id: String,
    pub path: String,
    pub tenant_id: String,
    pub class_uid: u32,
    pub ocsf_version: OcsfVersion,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub row_count: u64,
    pub stripe_count: u32,
    pub raw_wire_bytes: u64,
    pub segment_file_bytes: u64,
    pub source_type_ids: Vec<u16>,
    /// Per-segment stats: breakdown of bytes by section (typed, text, raw_ocsf, filters, header).
    pub section_bytes: BTreeMap<String, u64>,
    /// Segment-level enrichment provenance (`ipinfo_lite`, `threatfox`, `tor_exit_nodes`, ...).
    /// Stored ONCE per segment header instead of stamping `bundle_sha256` onto every event row!
    #[serde(default)]
    pub enrichment_provenance: Vec<EnrichmentProvenanceEntry>,
    /// Exact row count per `source_type_id` inside this segment — enables `< 1 ms` header-only
    /// RBAC-safe instant `| stats count`, `| stats count by class_uid`, and `| stats count by source_type`
    /// with ZERO column decompression!
    #[serde(default)]
    pub source_type_counts: BTreeMap<u16, u64>,
    /// Mapping from `source_type_id` -> human-readable `source_type` name inside this segment.
    #[serde(default)]
    pub source_type_names: BTreeMap<u16, String>,
}

/// Comparison operators for our unified `npl-filter` (non-null empty-string `""` semantics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CmpOp {
    Eq,
    Neq,
    Contains,
    ContainsIgnoreCase,
    Regex,
    RegexIgnoreCase,
    Gt,
    Gte,
    Lt,
    Lte,
}

mod arc_vec_string_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(v: &Arc<Vec<String>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<Vec<String>>, D::Error> {
        Vec::<String>::deserialize(d).map(Arc::new)
    }
}

/// Unified filter AST shared by Tier-0 Ingest, Gear-1 Pure Rust, and Gear-2 DuckDB pushdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterExpr {
    /// Field comparison (supports dotted OCSF paths & `array[].field` element-correlated matches).
    Compare {
        field: String,
        op: CmpOp,
        value: String,
    },
    /// Large set-membership equality predicate (`field IN (v1, v2, ...)`) backed by a shared
    /// `Arc<Vec<String>>` so 150k-IOC threat-feed queries never allocate millions of AST nodes.
    InSet {
        field: String,
        #[serde(with = "arc_vec_string_serde")]
        values: Arc<Vec<String>>,
    },
    /// Element-correlated predicate inside a nested array-of-structs (e.g. `enrichments` where
    /// `name == "ioc"` AND `provider == "misp"` on the SAME array element!).
    ArrayElemMatch {
        array_path: String,
        predicates: Vec<(String, CmpOp, String)>,
    },
    /// Bare keyword / substring across all searchable text fields (uses field-agnostic BinaryFuse8).
    Keyword(String),
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
    Not(Box<FilterExpr>),
    True,
}

/// Summary report emitted by each binary gate test / benchmark.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateResult {
    pub gate: String,
    pub passed: bool,
    pub summary: String,
    pub metrics: BTreeMap<String, f64>,
}

/// Decoded routing metadata extracted in 0 ns from an RFC 9562 `UUIDv8` event ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UuidV8Routing {
    pub event_time_ms: i64,
    pub class_slot: u16,
    pub class_uid: u32,
}

/// Compact 12-bit slot encoding for OCSF `class_uid` inside RFC 9562 UUIDv8.
/// Supports all standard OCSF classes (0..4095 directly; extended classes >4095 via table).
pub fn class_uid_to_slot(class_uid: u32) -> u16 {
    match class_uid {
        201001 => 4001u16.wrapping_add(90), // 4091: Registry Key Activity
        201002 => 4092,                     // Registry Value Activity
        0..=4090 => class_uid as u16,
        _ => 4095, // overflow bucket (requires class scan in that event hour)
    }
}

pub fn slot_to_class_uid(slot: u16) -> Option<u32> {
    match slot {
        4091 => Some(201001),
        4092 => Some(201002),
        4095 => None,
        s => Some(s as u32),
    }
}

/// Mint a valid 128-bit RFC 9562 `UUIDv8` self-routing event ID:
/// - Bits   0..48 : 48-bit unsigned `event_time_ms` (big-endian, ms since Unix epoch)
/// - Bits  48..52 : 4-bit version = `0b1000` (8)
/// - Bits  52..64 : 12-bit `class_slot` (`class_uid_to_slot`)
/// - Bits  64..66 : 2-bit RFC 9562 variant = `0b10`
/// - Bits  66..128: 62-bit `(shard_id:10 | seq_or_rand:52)`
pub fn mint_uuidv8(event_time_ms: i64, class_uid: u32, shard_id: u16, rand62: u64) -> [u8; 16] {
    let ts: u64 = (event_time_ms.max(0) as u64) & 0x0000_FFFF_FFFF_FFFF;
    let slot: u16 = class_uid_to_slot(class_uid) & 0x0FFF;

    let mut b = [0u8; 16];
    // 48-bit event_time_ms
    b[0] = ((ts >> 40) & 0xFF) as u8;
    b[1] = ((ts >> 32) & 0xFF) as u8;
    b[2] = ((ts >> 24) & 0xFF) as u8;
    b[3] = ((ts >> 16) & 0xFF) as u8;
    b[4] = ((ts >> 8) & 0xFF) as u8;
    b[5] = (ts & 0xFF) as u8;
    // version = 8 (top 4 bits) | top 4 bits of 12-bit class_slot
    b[6] = 0x80 | (((slot >> 8) & 0x0F) as u8);
    b[7] = (slot & 0xFF) as u8;
    // variant = 10 (top 2 bits) | 10-bit shard_id + 52-bit seq/rand
    let tail62: u64 = (((shard_id as u64) & 0x3FF) << 52) | (rand62 & 0x000F_FFFF_FFFF_FFFF);
    let tail_with_var: u64 = 0x8000_0000_0000_0000 | (tail62 & 0x3FFF_FFFF_FFFF_FFFF);
    b[8..16].copy_from_slice(&tail_with_var.to_be_bytes());
    b
}

/// Rewrite the `(event_time_ms, version, class_slot)` routing half of a UUIDv8 while keeping
/// its 64-bit `variant | shard | seq/rand` tail.
pub fn remint_uuidv8_routing(id: &[u8; 16], event_time_ms: i64, class_uid: u32) -> [u8; 16] {
    let fresh = mint_uuidv8(event_time_ms, class_uid, 0, 0);
    let mut out = *id;
    out[..8].copy_from_slice(&fresh[..8]);
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

/// Decode `(event_time_ms, class_slot, class_uid)` from an RFC 9562 `UUIDv8` in 0 ns.
pub fn decode_uuidv8(id: &[u8; 16]) -> Option<UuidV8Routing> {
    if (id[6] >> 4) != 8 || (id[8] >> 6) != 0b10 {
        return None;
    }
    let ts: u64 = ((id[0] as u64) << 40)
        | ((id[1] as u64) << 32)
        | ((id[2] as u64) << 24)
        | ((id[3] as u64) << 16)
        | ((id[4] as u64) << 8)
        | (id[5] as u64);
    let slot: u16 = (((id[6] & 0x0F) as u16) << 8) | (id[7] as u16);
    let class_uid = slot_to_class_uid(slot).unwrap_or(0);
    Some(UuidV8Routing {
        event_time_ms: ts as i64,
        class_slot: slot,
        class_uid,
    })
}

/// Entity types tracked by the two-tier (`ArcSwap` hot RAM + mmap `.prev` disk index) prevalence
/// pipeline (zero SlateDB / zero restamp).
///
/// Variant ordering appends the 5 v2.6.1 kinds AFTER the original 3 v2.6.0 kinds (`FileHash=0`,
/// `Domain=1`, `DestIp=2`) so existing `bincode` snapshots, `.state` files, and `OCSFPRV1`
/// sidecars remain 100% N-1 wire-compatible!
///
/// Deliberately excludes raw command lines / `cmdline_template` and URL paths (nearly 100% unique
/// per host, offering no rarity signal while exploding cardinality).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrevalenceEntityKind {
    FileHash,
    Domain,
    DestIp,
    RegisteredDomain,
    SrcIp,
    WebSrcIp,
    ProcessName,
    ParentChildProcess,
}

impl PrevalenceEntityKind {
    pub const COUNT: usize = 8;

    pub const ALL: [Self; Self::COUNT] = [
        Self::FileHash,
        Self::Domain,
        Self::DestIp,
        Self::RegisteredDomain,
        Self::SrcIp,
        Self::WebSrcIp,
        Self::ProcessName,
        Self::ParentChildProcess,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FileHash => "file_hash",
            Self::Domain => "domain",
            Self::DestIp => "dst_ip",
            Self::RegisteredDomain => "registered_domain",
            Self::SrcIp => "src_ip",
            Self::WebSrcIp => "web_src_ip",
            Self::ProcessName => "process_name",
            Self::ParentChildProcess => "parent_child_process",
        }
    }

    /// Compact 0-based wire tag used in `OCSFPRV1` segment sidecars, `.psr` spill runs, and
    /// `kind_counts: [u64; 8]` arrays.
    #[inline]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::FileHash => 0,
            Self::Domain => 1,
            Self::DestIp => 2,
            Self::RegisteredDomain => 3,
            Self::SrcIp => 4,
            Self::WebSrcIp => 5,
            Self::ProcessName => 6,
            Self::ParentChildProcess => 7,
        }
    }

    #[inline]
    pub const fn from_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::FileHash),
            1 => Some(Self::Domain),
            2 => Some(Self::DestIp),
            3 => Some(Self::RegisteredDomain),
            4 => Some(Self::SrcIp),
            5 => Some(Self::WebSrcIp),
            6 => Some(Self::ProcessName),
            7 => Some(Self::ParentChildProcess),
            _ => None,
        }
    }

    /// 1-based canonical domain-separation tag used in SHA-256 snapshot digests, restored seed
    /// hashes, and 128-bit `.prev` disk index keys (preserves `1, 2, 3` for the original 3 kinds
    /// so v2.6.0 snapshot digests remain byte-identical).
    #[inline]
    pub const fn hash_tag(self) -> u8 {
        self.wire_tag() + 1
    }

    /// True for the 3 entity kinds present since v2.6.0 (`FileHash`, `Domain`, `DestIp`).
    #[inline]
    pub const fn is_legacy_v260(self) -> bool {
        matches!(self, Self::FileHash | Self::Domain | Self::DestIp)
    }

    /// Alias for [`Self::is_legacy_v260`].
    #[inline]
    pub const fn is_legacy_v260_kind(self) -> bool {
        self.is_legacy_v260()
    }

    /// Work-conserving hot-RAM quota share (percentage points summing to 100) so high-cardinality
    /// `FileHash` (~135M) and `WebSrcIp` (~66M) bursts never evict lower-cardinality high-signal
    /// kinds (`RegisteredDomain`, `ProcessName`, `ParentChildProcess`, `SrcIp`, `DestIp`).
    #[inline]
    pub const fn ram_quota_weight(self) -> usize {
        match self {
            Self::FileHash => 22,
            Self::WebSrcIp => 18,
            Self::Domain => 14,
            Self::DestIp => 10,
            Self::SrcIp => 10,
            Self::ParentChildProcess => 10,
            Self::ProcessName => 8,
            Self::RegisteredDomain => 8,
        }
    }
}

/// Canonical domain-separated 128-bit `xxh3` key used by the disk-backed `.prev` sorted SSTable
/// and external streaming spill runs. Normalizes both `tenant_id` and `normalized_value` to ASCII
/// lowercase. Zero heap allocation for keys up to 384 bytes.
pub fn prevalence_disk_key_hash(
    tenant_id: &str,
    kind: PrevalenceEntityKind,
    normalized_value: &str,
) -> u128 {
    prevalence_disk_key_hash_impl(tenant_id, kind, normalized_value, true)
}

/// Legacy case-preserving variant of [`prevalence_disk_key_hash`] used strictly for read fallback
/// against pre-upgrade `.prev` disk indexes whose tenant keys contained uppercase ASCII characters.
pub fn prevalence_disk_key_hash_exact(
    tenant_id: &str,
    kind: PrevalenceEntityKind,
    normalized_value: &str,
) -> u128 {
    prevalence_disk_key_hash_impl(tenant_id, kind, normalized_value, false)
}

fn prevalence_disk_key_hash_impl(
    tenant_id: &str,
    kind: PrevalenceEntityKind,
    normalized_value: &str,
    lowercase_tenant: bool,
) -> u128 {
    let t = tenant_id.trim();
    let tenant = if t.is_empty() { "default" } else { t };
    let val = normalized_value.trim();
    let tenant_len_be = (tenant.len() as u32).to_be_bytes();
    // Prefix: b"NPV1\0" (5 B) + tenant_len (4 B BE) + tenant + b"\0" (1 B) + hash_tag (1 B) + b"\0" (1 B) + lower(val)
    let needed = 12 + tenant.len() + val.len();
    if needed <= 384 {
        let mut buf = [0u8; 384];
        buf[0..5].copy_from_slice(b"NPV1\0");
        buf[5..9].copy_from_slice(&tenant_len_be);
        let mut pos = 9;
        if lowercase_tenant {
            for b in tenant.bytes() {
                buf[pos] = b.to_ascii_lowercase();
                pos += 1;
            }
        } else {
            buf[pos..pos + tenant.len()].copy_from_slice(tenant.as_bytes());
            pos += tenant.len();
        }
        buf[pos] = 0;
        pos += 1;
        buf[pos] = kind.hash_tag();
        pos += 1;
        buf[pos] = 0;
        pos += 1;
        for b in val.bytes() {
            buf[pos] = b.to_ascii_lowercase();
            pos += 1;
        }
        xxhash_rust::xxh3::xxh3_128(&buf[..pos])
    } else {
        let mut buf = Vec::with_capacity(needed);
        buf.extend_from_slice(b"NPV1\0");
        buf.extend_from_slice(&tenant_len_be);
        if lowercase_tenant {
            buf.extend(tenant.bytes().map(|b| b.to_ascii_lowercase()));
        } else {
            buf.extend_from_slice(tenant.as_bytes());
        }
        buf.push(0);
        buf.push(kind.hash_tag());
        buf.push(0);
        buf.extend(val.bytes().map(|b| b.to_ascii_lowercase()));
        xxhash_rust::xxh3::xxh3_128(&buf)
    }
}

/// Normalize a hex file hash (`>= 32` ASCII hex chars -> lowercase).
pub fn normalize_prevalence_hex_hash(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Normalize a DNS / HTTP hostname for `PrevalenceEntityKind::Domain` (excludes IP literals and
/// whitespace, trims trailing dot, enforces <= 255 bytes).
pub fn normalize_prevalence_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        || !trimmed.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "unknown" | "<unknown>" | "(unknown)" | "none" | "(none)" | "null" | "(null)" | "nil" | "n/a" | "na" | "undefined" | "localhost"
    ) {
        return None;
    }
    Some(lower)
}

/// Fold a normalized domain name to its eTLD+1 registered domain using the compiled Public Suffix
/// List (`psl::domain_str`). Single-label hostnames, bare TLDs, and IP literals return `None`.
pub fn extract_registered_domain(raw_domain: &str) -> Option<String> {
    let norm = normalize_prevalence_domain(raw_domain)?;
    if !norm.contains('.') {
        return None;
    }
    let reg = psl::domain_str(&norm)?;
    if reg.is_empty() || !reg.contains('.') {
        return None;
    }
    Some(reg.to_string())
}

/// Normalize a process executable name or path to its lowercase basename (e.g.
/// `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` -> `powershell.exe`,
/// `/usr/bin/curl` -> `curl`). Rejects empty, overly long (`> 128 B`), control-char, or
/// pure-numeric strings.
pub fn normalize_process_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if base.is_empty()
        || base.len() > 128
        || base.bytes().any(|b| b < 0x20 || b == 0x7f)
        || base.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

/// Format a normalized `parent->child` process pair for `PrevalenceEntityKind::ParentChildProcess`.
pub fn format_parent_child_process(parent_raw: &str, child_raw: &str) -> Option<String> {
    let parent = normalize_process_basename(parent_raw)?;
    let child = normalize_process_basename(child_raw)?;
    Some(format!("{parent}->{child}"))
}

/// True when an OCSF record represents HTTP/Web/Proxy/WAF traffic whose external client IP belongs
/// in `PrevalenceEntityKind::WebSrcIp` rather than general network/auth `SrcIp`.
#[inline]
pub fn is_web_prevalence_event(
    class_uid: u32,
    root: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    matches!(class_uid, 4002 | 4006) || root.get("http_request").is_some_and(|v| v.is_object())
}

/// Extract the **rightmost** canonical public client IP from an `X-Forwarded-For` header string
/// (comma-separated or JSON array string). Selecting the rightmost public hop prevents attackers
/// from spoofing arbitrary client IPs at the leftmost edge of `X-Forwarded-For` (`P2`).
pub fn extract_rightmost_public_xff_from_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('[') {
        if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            for item in arr.iter().rev() {
                if let Some(s) = item.as_str() {
                    for hop in s.rsplit(',') {
                        let cleaned = hop
                            .trim()
                            .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
                        if let Some((_, canon)) = canonical_public_ip(cleaned) {
                            return Some(canon);
                        }
                    }
                }
            }
            return None;
        }
    }
    for hop in trimmed.rsplit(',') {
        let cleaned = hop
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
        if let Some((_, canon)) = canonical_public_ip(cleaned) {
            return Some(canon);
        }
    }
    None
}

/// Extract the **rightmost** canonical public client IP from `http_request.x_forwarded_for`
/// (supporting both JSON arrays and comma-separated header strings).
pub fn extract_rightmost_public_xff_ip(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    let xff = root.get("http_request")?.get("x_forwarded_for")?;
    match xff {
        serde_json::Value::String(s) => extract_rightmost_public_xff_from_str(s),
        serde_json::Value::Array(arr) => {
            for item in arr.iter().rev() {
                if let Some(s) = item.as_str() {
                    if let Some(canon) = extract_rightmost_public_xff_from_str(s) {
                        return Some(canon);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Extract the spoof-resistant client IP for `PrevalenceEntityKind::WebSrcIp` (`P2`):
/// 1. Prefer the direct peer `src_endpoint.ip` whenever it is a public/routable IP (ignoring any
///    client-supplied `X-Forwarded-For` header that could be spoofed!).
/// 2. ONLY inspect `http_request.x_forwarded_for` when `src_endpoint.ip` is missing, private,
///    loopback, or otherwise non-public (behind an internal reverse proxy / load balancer), and
///    select the **rightmost** public non-private IP hop!
pub fn extract_web_src_ip(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    if let Some(src_ip) = root
        .get("src_endpoint")
        .and_then(|s| s.get("ip"))
        .and_then(serde_json::Value::as_str)
    {
        if let Some((_, canon)) = canonical_public_ip(src_ip) {
            return Some(canon);
        }
    }
    extract_rightmost_public_xff_ip(root)
}

/// Legacy alias kept for source compatibility: delegates to [`extract_rightmost_public_xff_ip`].
pub fn extract_first_public_xff_ip(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    extract_rightmost_public_xff_ip(root)
}

/// Read-only disk/mmap prevalence lookup tier attached to [`PrevalenceSnapshot`] (implemented by
/// `storage::prevalence_disk::PrevalenceDiskIndex`).
pub trait PrevalenceDiskLookup: Send + Sync + std::fmt::Debug {
    fn lookup_for_tenant(
        &self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<PrevalenceRecord>;

    /// Legacy case-preserving disk lookup used strictly when probing pre-upgrade `.prev` files
    /// alongside mixed-case RAM tenant keys.
    fn lookup_for_tenant_exact(
        &self,
        _tenant_id: &str,
        _kind: PrevalenceEntityKind,
        _normalized_value: &str,
    ) -> Option<PrevalenceRecord> {
        None
    }

    fn entry_count(&self) -> u64;

    fn kind_count(&self, kind: PrevalenceEntityKind) -> u64 {
        self.kind_counts()[kind.wire_tag() as usize]
    }

    fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT];

    fn file_bytes(&self) -> u64;

    fn erasure_generation(&self) -> u64;

    fn file_sha256(&self) -> &str;

    fn built_at_ms(&self) -> i64 {
        0
    }
}

/// Lossless host-cardinality sketch serialized in external `.psr` spill runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrevalenceSpillHostSketch {
    /// Exact distinct host hashes (`1..=16`).
    Exact(Vec<u64>),
    /// 48-byte 64-register 6-bit HLL plus optional legacy restored baseline (`> 16` hosts).
    Hll { regs: [u8; 48], restored_base: u32 },
}

/// One UTC-day bucket carried in an external `.psr` spill run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevalenceSpillDayBucket {
    pub day: i32,
    pub first_seen_secs: u32,
    pub last_seen_secs: u32,
    pub event_count: u32,
    pub hosts: PrevalenceSpillHostSketch,
}

/// One entity's lossless rolling state record emitted to an external `.psr` spill run keyed by
/// 128-bit `prevalence_disk_key_hash(tenant_id, kind, normalized_value)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevalenceSpillRecord {
    pub key_hash: u128,
    pub kind: PrevalenceEntityKind,
    pub days: Vec<PrevalenceSpillDayBucket>,
}

/// Sink that persists cold evicted batches from [`crate::ingest::PrevalenceBuilder`] as sorted
/// `.psr` spill runs on local NVMe instead of discarding them when RAM hits `max_entities`.
pub trait PrevalenceSpillSink: Send + Sync + std::fmt::Debug {
    /// Persist `records` (unsorted or sorted) as a new sorted, Zstd-compressed `.psr` spill run.
    fn write_spill_batch(&self, records: Vec<PrevalenceSpillRecord>) -> anyhow::Result<usize>;
}

/// Lock-free lazy bitmask cache (`bit 15` = initialized, `bits 0..=7` = tracked entity kinds) plus
/// lazy list of any pre-upgrade mixed-case tenant keys in `tenant_entries` (empty for normalized
/// snapshots) so `PrevalenceSnapshot::tracks_kind()` and case-insensitive `lookup_record_for_tenant`
/// are O(1) on the hot path without breaking `Clone`/`Default`/`Serialize`/`Deserialize`.
#[derive(Debug, Default)]
pub struct PrevalenceKindMaskCache {
    mask: std::sync::atomic::AtomicU16,
    mixed_case_tenants: std::sync::OnceLock<Vec<String>>,
}

impl Clone for PrevalenceKindMaskCache {
    fn clone(&self) -> Self {
        Self {
            mask: std::sync::atomic::AtomicU16::new(
                self.mask.load(std::sync::atomic::Ordering::Relaxed),
            ),
            mixed_case_tenants: std::sync::OnceLock::new(),
        }
    }
}

impl PrevalenceKindMaskCache {
    pub const fn new() -> Self {
        Self {
            mask: std::sync::atomic::AtomicU16::new(0),
            mixed_case_tenants: std::sync::OnceLock::new(),
        }
    }

    #[inline]
    pub fn reset(&self) {
        self.mask.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub fn get_or_init(&self, compute: impl FnOnce() -> u8) -> u8 {
        let cur = self.mask.load(std::sync::atomic::Ordering::Relaxed);
        if (cur & 0x8000) != 0 {
            return (cur & 0x00FF) as u8;
        }
        let bits = compute();
        self.mask
            .store(0x8000 | (bits as u16), std::sync::atomic::Ordering::Relaxed);
        bits
    }

    #[inline]
    pub fn mixed_case_tenants(&self, compute: impl FnOnce() -> Vec<String>) -> &[String] {
        self.mixed_case_tenants.get_or_init(compute).as_slice()
    }
}

/// One deduplicated `(entity_kind, normalized_value, host_hash)` observation emitted for free
/// while `SegmentWriter` scans a segment (used by the decoupled out-of-band `PrevalenceBuilder`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevalenceObservation {
    pub kind: PrevalenceEntityKind,
    pub value: String,
    pub host_hash: u64,
    pub event_time_ms: i64,
    pub count: u32,
}

/// Tiny per-segment prevalence sidecar written alongside immutable segments for decoupled rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SegmentPrevalenceSidecar {
    pub segment_id: String,
    pub tenant_id: String,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub observations: Vec<PrevalenceObservation>,
}

/// Default rarity threshold (`host_count < rarity_threshold`) used when no persisted
/// admin setting has overridden the engine's runtime configuration.
pub const DEFAULT_PREVALENCE_RARITY_THRESHOLD: u32 = 5;

/// Runtime tracking toggles gating query-time prevalence lookups per entity family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevalenceTrackingFlags {
    pub hash: bool,
    pub domain: bool,
    pub ip: bool,
}

impl Default for PrevalenceTrackingFlags {
    fn default() -> Self {
        Self::ALL
    }
}

impl PrevalenceTrackingFlags {
    pub const ALL: Self = Self {
        hash: true,
        domain: true,
        ip: true,
    };

    #[inline]
    pub const fn new(hash: bool, domain: bool, ip: bool) -> Self {
        Self { hash, domain, ip }
    }

    #[inline]
    pub const fn allows_kind(self, kind: PrevalenceEntityKind) -> bool {
        match kind {
            PrevalenceEntityKind::FileHash => self.hash,
            PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain => self.domain,
            PrevalenceEntityKind::DestIp
            | PrevalenceEntityKind::SrcIp
            | PrevalenceEntityKind::WebSrcIp => self.ip,
            PrevalenceEntityKind::ProcessName | PrevalenceEntityKind::ParentChildProcess => true,
        }
    }
}

/// Runtime query-time prevalence settings (`rarity_threshold` + per-family tracking toggles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevalenceRuntimeSettings {
    /// Strict upper bound (`host_count < rarity_threshold`) classifying an artifact as rare.
    pub rarity_threshold: u32,
    /// Per-entity-family tracking toggles (`hash`, `domain`, `ip`).
    pub tracking: PrevalenceTrackingFlags,
}

impl Default for PrevalenceRuntimeSettings {
    fn default() -> Self {
        Self {
            rarity_threshold: DEFAULT_PREVALENCE_RARITY_THRESHOLD,
            tracking: PrevalenceTrackingFlags::ALL,
        }
    }
}

impl PrevalenceRuntimeSettings {
    #[inline]
    pub const fn new(rarity_threshold: u32, tracking: PrevalenceTrackingFlags) -> Self {
        let threshold = if rarity_threshold == 0 {
            1
        } else {
            rarity_threshold
        };
        Self {
            rarity_threshold: threshold,
            tracking,
        }
    }

    /// Pack into a single `u64` for wait-free atomic snapshots without torn reads between
    /// `rarity_threshold` and the tracking toggle bits.
    #[inline]
    pub const fn pack(self) -> u64 {
        let threshold = if self.rarity_threshold == 0 {
            1
        } else {
            self.rarity_threshold
        };
        (threshold as u64)
            | ((self.tracking.hash as u64) << 32)
            | ((self.tracking.domain as u64) << 33)
            | ((self.tracking.ip as u64) << 34)
    }

    /// Unpack from the compact atomic `u64` representation.
    #[inline]
    pub const fn unpack(bits: u64) -> Self {
        let raw_threshold = (bits & 0xFFFF_FFFF) as u32;
        let threshold = if raw_threshold == 0 { 1 } else { raw_threshold };
        Self {
            rarity_threshold: threshold,
            tracking: PrevalenceTrackingFlags {
                hash: (bits & (1u64 << 32)) != 0,
                domain: (bits & (1u64 << 33)) != 0,
                ip: (bits & (1u64 << 34)) != 0,
            },
        }
    }
}

/// One entity's fleet-wide prevalence entry in an immutable `PrevalenceSnapshot`.
/// Exact for rare entities (`host_count <= 16`, `is_exact = true`), HyperLogLog sketch above 16.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevalenceRecord {
    pub host_count: u32,
    pub is_exact: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub event_count: u64,
}

impl PrevalenceRecord {
    /// Classify a host count against `rarity_threshold` using the strict `< rarity_threshold`
    /// rarity bound shared across NanoSIEM (`is_rare == (host_count < rarity_threshold)`).
    #[inline]
    pub fn rarity_label_for_host_count(host_count: u32, rarity_threshold: u32) -> &'static str {
        let threshold = rarity_threshold.max(1);
        if host_count <= 1 {
            "novel"
        } else if host_count < threshold {
            "rare"
        } else if host_count <= threshold.saturating_mul(3).max(16) {
            "uncommon"
        } else {
            "common"
        }
    }

    /// Classify this record's `host_count` against the configured `rarity_threshold`.
    #[inline]
    pub fn rarity_label_for_threshold(&self, rarity_threshold: u32) -> &'static str {
        Self::rarity_label_for_host_count(self.host_count, rarity_threshold)
    }

    /// Backward-compatible classification using [`DEFAULT_PREVALENCE_RARITY_THRESHOLD`].
    #[inline]
    pub fn rarity_label(&self) -> &'static str {
        self.rarity_label_for_threshold(DEFAULT_PREVALENCE_RARITY_THRESHOLD)
    }
}

/// Immutable, SHA-256-verified prevalence snapshot shared by BOTH ingest stamping (`ArcSwap`,
/// ~5 ns/event, zero blocking even if the publisher crashes) AND query-time `| prevalence`.
///
/// Supports two-tier lookup: hot in-RAM `tenant_entries` / `entries` first (~5 ns), falling back
/// transparently to an optional memory-mapped disk SSTable (`disk_index`, capable of 225M+ keys
/// with bounded pod RAM).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrevalenceSnapshot {
    pub snapshot_sha256: String,
    pub revision: String,
    pub built_at_ms: i64,
    pub window_days: u16,
    /// Single-tenant / legacy entries map (used only when `tenant_entries` is empty).
    pub entries: std::collections::HashMap<(PrevalenceEntityKind, String), PrevalenceRecord>,
    /// Strictly tenant-isolated multi-tenant entries keyed by `(tenant_id, kind, normalized_value)`.
    /// When non-empty, `lookup_for_tenant` queries ONLY this map (fail-closed across tenants!).
    #[serde(default)]
    pub tenant_entries:
        std::collections::HashMap<(String, PrevalenceEntityKind, String), PrevalenceRecord>,
    /// Optional memory-mapped `.prev` disk index backing hundreds of millions of spilled keys
    /// outside the Rust heap (`#[serde(skip)]` preserves 100% N-1 `bincode` wire compatibility!).
    #[serde(skip)]
    pub disk_index: Option<std::sync::Arc<dyn PrevalenceDiskLookup>>,
    /// Optional shared wait-free `ArcSwap` disk-index slot for zero-copy dynamic `.prev` swaps
    /// (`PrevalenceSyncLoop`) without deep-cloning the hot in-RAM `HashMap`.
    #[serde(skip)]
    pub shared_disk_index:
        Option<std::sync::Arc<arc_swap::ArcSwap<Option<std::sync::Arc<dyn PrevalenceDiskLookup>>>>>,
    /// Lazy O(1) cache of which `PrevalenceEntityKind`s are present in the immutable hot RAM maps.
    /// Combined live with the active disk index's `kind_counts()` so dynamic `shared_disk_index`
    /// swaps take effect immediately with zero stale cache.
    #[serde(skip)]
    pub tracked_kinds_cache: PrevalenceKindMaskCache,
}

impl PrevalenceSnapshot {
    /// Attach a read-only memory-mapped disk index to this snapshot (resets kind-mask cache).
    pub fn with_disk_index(
        mut self,
        disk_index: Option<std::sync::Arc<dyn PrevalenceDiskLookup>>,
    ) -> Self {
        self.disk_index = disk_index;
        self.shared_disk_index = None;
        self.tracked_kinds_cache.reset();
        self
    }

    /// Attach a shared wait-free `ArcSwap` disk-index slot to this snapshot for zero-copy `.prev`
    /// updates without cloning the in-RAM maps.
    pub fn with_shared_disk_index(
        mut self,
        slot: std::sync::Arc<
            arc_swap::ArcSwap<Option<std::sync::Arc<dyn PrevalenceDiskLookup>>>,
        >,
    ) -> Self {
        self.disk_index = None;
        self.shared_disk_index = Some(slot);
        self.tracked_kinds_cache.reset();
        self
    }

    /// Return the active disk index, consulting `shared_disk_index` first when attached, otherwise
    /// falling back to the static `disk_index` field.
    pub fn active_disk_index(&self) -> Option<std::sync::Arc<dyn PrevalenceDiskLookup>> {
        if let Some(slot) = self.shared_disk_index.as_ref() {
            return (**slot.load()).clone();
        }
        self.disk_index.clone()
    }

    /// Wait-free borrowed access to the active disk index (zero `Arc` refcount bump on the hot path).
    #[inline]
    fn with_active_disk_index<R>(
        &self,
        f: impl FnOnce(Option<&dyn PrevalenceDiskLookup>) -> R,
    ) -> R {
        if let Some(slot) = self.shared_disk_index.as_ref() {
            let guard = slot.load();
            return f((**guard).as_deref());
        }
        f(self.disk_index.as_deref())
    }

    /// Merge hot-RAM and `.prev` disk records when an entity exists in both tiers so an incomplete
    /// post-eviction hot-RAM fragment (`host_count = 1`) never shadows a higher historical count
    /// or earlier `first_seen_ms` stored in `.prev` (P0 #3).
    #[inline]
    pub(crate) fn merge_tier_records(
        ram: &PrevalenceRecord,
        disk: &PrevalenceRecord,
    ) -> PrevalenceRecord {
        let host_count = ram.host_count.max(disk.host_count);
        let is_exact = if ram.host_count > disk.host_count {
            ram.is_exact
        } else if disk.host_count > ram.host_count {
            disk.is_exact
        } else {
            ram.is_exact && disk.is_exact
        };
        let first_seen_ms = match (ram.first_seen_ms > 0, disk.first_seen_ms > 0) {
            (true, true) => ram.first_seen_ms.min(disk.first_seen_ms),
            (true, false) => ram.first_seen_ms,
            (false, true) => disk.first_seen_ms,
            (false, false) => 0,
        };
        PrevalenceRecord {
            host_count,
            is_exact,
            first_seen_ms,
            last_seen_ms: ram.last_seen_ms.max(disk.last_seen_ms),
            event_count: ram.event_count.max(disk.event_count),
        }
    }

    /// Lookup an entity in the hot RAM tier strictly scoped to `tenant_id` (fail-closed across
    /// tenants when `tenant_entries` is populated!). For two-tier RAM + disk lookup use
    /// [`Self::lookup_record_for_tenant`].
    #[inline]
    fn mixed_case_tenants(&self) -> &[String] {
        self.tracked_kinds_cache.mixed_case_tenants(|| {
            let mut out: Vec<String> = Vec::new();
            for (tid, _, _) in self.tenant_entries.keys() {
                if tid.bytes().any(|b| b.is_ascii_uppercase()) && !out.contains(tid) {
                    out.push(tid.clone());
                }
            }
            out.sort();
            out
        })
    }

    pub fn lookup_for_tenant(
        &self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<&PrevalenceRecord> {
        let lower = normalized_value.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if !self.tenant_entries.is_empty() {
            let trimmed = tenant_id.trim();
            let tenant_lc = if trimmed.is_empty() {
                "default".to_string()
            } else {
                trimmed.to_ascii_lowercase()
            };
            if let Some(rec) = self
                .tenant_entries
                .get(&(tenant_lc.clone(), kind, lower.clone()))
            {
                return Some(rec);
            }
            for legacy_tid in self.mixed_case_tenants() {
                if legacy_tid.eq_ignore_ascii_case(&tenant_lc) {
                    if let Some(rec) = self
                        .tenant_entries
                        .get(&(legacy_tid.clone(), kind, lower.clone()))
                    {
                        return Some(rec);
                    }
                }
            }
            return None;
        }
        self.entries.get(&(kind, lower))
    }

    /// Two-tier tenant-scoped lookup: probes BOTH hot RAM (~5 ns) AND the active memory-mapped
    /// `.prev` disk index (strictly tenant-isolated via 128-bit domain-separated hashing!) and
    /// merges both records when present so post-eviction hot-RAM fragments never downgrade
    /// historical `.prev` counts to `novel = 1`.
    pub fn lookup_record_for_tenant(
        &self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<PrevalenceRecord> {
        let lower = normalized_value.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        let trimmed = tenant_id.trim();
        let tenant_lc = if trimmed.is_empty() {
            "default".to_string()
        } else {
            trimmed.to_ascii_lowercase()
        };
        let legacy_tids: &[String] = if self.tenant_entries.is_empty() {
            &[]
        } else {
            self.mixed_case_tenants()
        };
        let mut merged: Option<PrevalenceRecord> = None;
        let merge_in = |acc: &mut Option<PrevalenceRecord>, rec: PrevalenceRecord| {
            *acc = Some(match acc.take() {
                Some(prev) => Self::merge_tier_records(&prev, &rec),
                None => rec,
            });
        };

        let disk = self.with_active_disk_index(|opt_disk| {
            let d = opt_disk?;
            let mut d_acc = d.lookup_for_tenant(&tenant_lc, kind, &lower);
            for legacy_tid in legacy_tids {
                if legacy_tid.eq_ignore_ascii_case(&tenant_lc) {
                    if let Some(rec) = d.lookup_for_tenant_exact(legacy_tid, kind, &lower) {
                        d_acc = Some(match d_acc {
                            Some(prev) => Self::merge_tier_records(&prev, &rec),
                            None => rec,
                        });
                    }
                }
            }
            d_acc
        });
        if let Some(d) = disk {
            merge_in(&mut merged, d);
        }

        if !self.tenant_entries.is_empty() {
            if let Some(r) = self
                .tenant_entries
                .get(&(tenant_lc.clone(), kind, lower.clone()))
            {
                merge_in(&mut merged, r.clone());
            }
            for legacy_tid in legacy_tids {
                if legacy_tid.eq_ignore_ascii_case(&tenant_lc) {
                    if let Some(r) = self
                        .tenant_entries
                        .get(&(legacy_tid.clone(), kind, lower.clone()))
                    {
                        merge_in(&mut merged, r.clone());
                    }
                }
            }
        } else if let Some(r) = self.entries.get(&(kind, lower)) {
            merge_in(&mut merged, r.clone());
        }
        merged
    }

    /// Single-tenant / default RAM lookup helper (for single-tenant snapshots or `"default"` tenant).
    pub fn lookup(
        &self,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<&PrevalenceRecord> {
        let lower = normalized_value.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if !self.tenant_entries.is_empty() {
            return self
                .tenant_entries
                .get(&("default".to_string(), kind, lower));
        }
        self.entries.get(&(kind, lower))
    }

    /// Two-tier single-tenant / `"default"` lookup checking hot RAM and active disk index.
    pub fn lookup_record(
        &self,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<PrevalenceRecord> {
        self.lookup_record_for_tenant("default", kind, normalized_value)
    }

    /// True when this snapshot (hot RAM or active disk index) actively tracks `kind`.
    ///
    /// For the 3 legacy v2.6.0 kinds (`FileHash`, `Domain`, `DestIp`), returns `true` whenever
    /// the snapshot is non-empty (preserving v2.6.0 behavior). For the 5 v2.6.1 kinds, returns
    /// `true` once at least one entity of `kind` exists in hot RAM or the active `.prev` disk
    /// index, preventing false `novel=1` floods during N-1 rolling upgrades from v2.6.0 snapshots!
    #[inline]
    pub fn tracks_kind(&self, kind: PrevalenceEntityKind) -> bool {
        if self.is_empty() {
            return false;
        }
        if kind.is_legacy_v260() {
            return true;
        }
        let ram_mask = self.tracked_kinds_cache.get_or_init(|| {
            let mut bits = 0u8;
            if !self.tenant_entries.is_empty() {
                for (_, k, _) in self.tenant_entries.keys() {
                    bits |= 1u8 << k.wire_tag();
                    if bits == 0xFF {
                        break;
                    }
                }
            } else {
                for (k, _) in self.entries.keys() {
                    bits |= 1u8 << k.wire_tag();
                    if bits == 0xFF {
                        break;
                    }
                }
            }
            bits
        });
        let bit = 1u8 << kind.wire_tag();
        if (ram_mask & bit) != 0 {
            return true;
        }
        self.with_active_disk_index(|opt_disk| {
            opt_disk.is_some_and(|disk| disk.kind_counts()[kind.wire_tag() as usize] > 0)
        })
    }

    /// Number of entities resident in the hot in-RAM snapshot tier.
    pub fn len(&self) -> usize {
        if !self.tenant_entries.is_empty() {
            self.tenant_entries.len()
        } else {
            self.entries.len()
        }
    }

    /// Total entities queryable across BOTH hot RAM and the active disk index (note: hot RAM
    /// keys may overlap disk keys, so `max(ram, disk)` is a tight lower bound; disk index stores
    /// the complete merged universe when present).
    pub fn total_len(&self) -> u64 {
        let ram = self.len() as u64;
        let disk = self.with_active_disk_index(|opt_disk| opt_disk.map_or(0, |d| d.entry_count()));
        ram.max(disk)
    }

    /// Per-kind entity counts (preferring the complete active disk index when attached, otherwise hot RAM).
    pub fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT] {
        if let Some(counts) = self.with_active_disk_index(|opt_disk| {
            opt_disk
                .filter(|d| d.entry_count() > 0)
                .map(|d| d.kind_counts())
        }) {
            return counts;
        }
        let mut counts = [0u64; PrevalenceEntityKind::COUNT];
        if !self.tenant_entries.is_empty() {
            for (_, k, _) in self.tenant_entries.keys() {
                counts[k.wire_tag() as usize] += 1;
            }
        } else {
            for (k, _) in self.entries.keys() {
                counts[k.wire_tag() as usize] += 1;
            }
        }
        counts
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.tenant_entries.is_empty()
            && self.with_active_disk_index(|opt_disk| {
                opt_disk.is_none_or(|d| d.entry_count() == 0)
            })
    }

    pub fn provenance(&self) -> EnrichmentProvenanceEntry {
        EnrichmentProvenanceEntry {
            feed_id: "prevalence".to_string(),
            snapshot_sha256: self.snapshot_sha256.clone(),
            revision: self.revision.clone(),
            enriched_at_ms: self.built_at_ms,
        }
    }
}

/// Canonicalize an IP address (unwrapping IPv4-mapped IPv6 `::ffff:a.b.c.d` -> `IpAddr::V4`).
#[inline]
pub fn canonicalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
    }
}

/// Canonical fast (~2 ns) check returning `true` ONLY for globally routable public IPs.
/// Unwraps IPv4-mapped IPv6 (`::ffff:10.0.0.1` -> rejected as private!) and rejects RFC1918,
/// loopback, link-local, CGNAT (`100.64.0.0/10`), multicast, broadcast/reserved, unspecified,
/// IPv6 ULA (`fc00::/7`), Link-Local (`fe80::/10`), RFC 3849 doc (`2001:db8::/32`), and
/// NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`).
#[inline]
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match canonicalize_ip(ip) {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0
                || o[0] == 10
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || o[0] >= 224
            {
                return false;
            }
            true
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let segs = v6.segments();
            // fc00::/7 (ULA)
            if (segs[0] & 0xFE00) == 0xFC00 {
                return false;
            }
            // fe80::/10 (Link-Local)
            if (segs[0] & 0xFFC0) == 0xFE80 {
                return false;
            }
            // 2001:db8::/32 (RFC 3849 documentation)
            if segs[0] == 0x2001 && segs[1] == 0x0DB8 {
                return false;
            }
            // 64:ff9b::/96 (RFC 6052 well-known NAT64) & 64:ff9b:1::/48 (RFC 8215 local NAT64)
            if segs[0] == 0x0064 && segs[1] == 0xFF9B {
                if (segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 1 {
                    return false;
                }
            }
            true
        }
    }
}

/// Parse, canonicalize (unwrapping `::ffff:x.x.x.x` -> IPv4), and validate that `raw` is a public IP.
/// Returns `Some((canonical_ip, canonical_lowercase_string))` for public IPs, `None` for invalid or
/// private/special/documentation/NAT64 addresses.
#[inline]
pub fn canonical_public_ip(raw: &str) -> Option<(std::net::IpAddr, String)> {
    let parsed: std::net::IpAddr = raw.trim().parse().ok()?;
    let canon = canonicalize_ip(parsed);
    if !is_public_ip(canon) {
        return None;
    }
    Some((canon, canon.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remint_id_if_routing_stale_tracks_time_and_class_and_metadata_uid() {
        let orig = mint_uuidv8(1_760_000_000_000, 0, 7, 0x1234_5678);
        let old_uid = uuid::Uuid::from_bytes(orig).to_string();
        let mut rec = OcsfRecord {
            id: orig,
            event_time_ms: 1_760_000_000_000,
            ingest_time_ms: 1_760_000_000_005,
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "syslog".into(),
            payload: serde_json::json!({ "metadata": { "uid": old_uid } }),
            wire_bytes: 1,
            matched_rule_ids: Vec::new(),
        };
        // Unchanged routing -> untouched.
        assert!(!rec.remint_id_if_routing_stale());
        assert_eq!(rec.id, orig);

        // Ingest reclassifies + corrects time -> routing re-minted, tail preserved.
        rec.class_uid = 6003;
        rec.event_time_ms = 1_759_999_000_000;
        assert!(rec.remint_id_if_routing_stale());
        let r = decode_uuidv8(&rec.id).unwrap();
        assert_eq!(r.event_time_ms, 1_759_999_000_000);
        assert_eq!(r.class_slot, class_uid_to_slot(6003));
        assert_eq!(&rec.id[8..], &orig[8..], "shard/seq/rand tail preserved");
        let new_uid = uuid::Uuid::from_bytes(rec.id).to_string();
        assert_eq!(rec.payload["metadata"]["uid"], serde_json::json!(new_uid));
        assert_eq!(uuid::Uuid::from_bytes(rec.id).get_version_num(), 8);

        // A vendor-supplied metadata.uid that did not mirror the id is never overwritten.
        rec.payload = serde_json::json!({ "metadata": { "uid": "vendor-123" } });
        rec.class_uid = 1007;
        assert!(rec.remint_id_if_routing_stale());
        assert_eq!(rec.payload["metadata"]["uid"], serde_json::json!("vendor-123"));

        // Non-UUIDv8 ids are left alone.
        rec.id = *uuid::Uuid::now_v7().as_bytes();
        let before = rec.id;
        rec.class_uid = 4001;
        assert!(!rec.remint_id_if_routing_stale());
        assert_eq!(rec.id, before);
    }

    #[test]
    fn utc_day_bucket_and_dirty_data_policy_defaults() {
        assert_eq!(MS_PER_DAY, 86_400_000);
        assert_eq!(utc_day_bucket(0), 0);
        assert_eq!(utc_day_bucket(MS_PER_DAY - 1), 0);
        assert_eq!(utc_day_bucket(MS_PER_DAY), 1);
        assert_eq!(utc_day_bucket(-1), -1);
        assert_eq!(utc_day_bucket(-MS_PER_DAY), -1);
        assert_eq!(utc_day_bucket(-MS_PER_DAY - 1), -2);
        assert_eq!(utc_day_bucket(1_787_083_500_000), 20_683);
        // Extreme i64 values clamp without panicking.
        assert_eq!(utc_day_bucket(i64::MIN), i32::MIN);
        assert_eq!(utc_day_bucket(i64::MAX), i32::MAX);

        let policy = DirtyDataPolicy::default();
        assert_eq!(policy.max_future_skew_ms, 15 * 60 * 1_000);
        assert_eq!(policy.max_past_skew_ms, 365 * MS_PER_DAY);
        assert_eq!(policy.max_event_bytes, 1_048_576);
        assert_eq!(policy.max_raw_data_bytes, 262_144);
    }

    #[test]
    fn ocsf_version_parse_preserves_future_1_x_and_2_x_without_downgrading_to_1_9() {
        assert_eq!(OcsfVersion::parse("1.8.0"), OcsfVersion::V1_8);
        assert_eq!(OcsfVersion::parse("1.9.0"), OcsfVersion::V1_9);
        assert_eq!(OcsfVersion::parse("1.10.0"), OcsfVersion::V1_10);
        assert_eq!(OcsfVersion::parse("1.11.0"), OcsfVersion::V1_10);
        assert_eq!(OcsfVersion::parse("1.12.3"), OcsfVersion::V1_10);
        assert_eq!(OcsfVersion::parse("v1.15.0-dev"), OcsfVersion::V1_10);
        assert_eq!(OcsfVersion::parse("2.0.0"), OcsfVersion::V2_0);
        assert_eq!(OcsfVersion::parse("2.1.0"), OcsfVersion::V2_0);
        assert_eq!(OcsfVersion::parse("3.0.0"), OcsfVersion::V2_0);
        assert_eq!(OcsfVersion::parse("1.10.0").as_str(), "1.10.0");
    }

    #[test]
    fn ocsf_record_authoritative_tenant_stamp_read_and_strip() {
        let mut rec = OcsfRecord {
            id: [1u8; 16],
            event_time_ms: 1_767_000_000_000,
            ingest_time_ms: 1_767_000_000_000,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".to_string(),
            payload: serde_json::json!({
                "class_uid": 1007,
                "metadata": {
                    "version": "1.10.0",
                    "_nano_tenant_id": "spoofed-tenant"
                }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        assert_eq!(rec.authoritative_tenant_id(), "spoofed-tenant");

        // Authoritative stamp overwrites any caller-supplied value and trims whitespace.
        rec.stamp_authoritative_tenant_id("  tenant-a  ");
        assert_eq!(rec.authoritative_tenant_id(), "tenant-a");
        assert_eq!(rec.payload["metadata"]["version"], "1.10.0");
        assert_eq!(
            rec.payload["metadata"][INTERNAL_TENANT_META_KEY],
            "tenant-a"
        );

        // Strip removes ONLY `_nano_tenant_id`, preserving customer OCSF metadata cleanly.
        rec.strip_internal_tenant_id();
        assert_eq!(rec.authoritative_tenant_id(), "default");
        assert_eq!(rec.payload["metadata"]["version"], "1.10.0");
        assert!(rec.payload["metadata"].get(INTERNAL_TENANT_META_KEY).is_none());

        // Stamping `"default"` or empty clears any previously stamped/spoofed tenant.
        rec.stamp_authoritative_tenant_id("tenant-b");
        assert_eq!(rec.authoritative_tenant_id(), "tenant-b");
        rec.stamp_authoritative_tenant_id("default");
        assert_eq!(rec.authoritative_tenant_id(), "default");
        assert!(rec.payload["metadata"].get(INTERNAL_TENANT_META_KEY).is_none());

        rec.stamp_authoritative_tenant_id("tenant-c");
        rec.stamp_authoritative_tenant_id("   ");
        assert_eq!(rec.authoritative_tenant_id(), "default");
        assert!(rec.payload["metadata"].get(INTERNAL_TENANT_META_KEY).is_none());

        // Non-object payload / non-object metadata is normalized safely without panicking.
        rec.payload = Value::Null;
        rec.stamp_authoritative_tenant_id("tenant-d");
        assert_eq!(rec.authoritative_tenant_id(), "tenant-d");
        rec.strip_internal_tenant_id();
        assert_eq!(rec.authoritative_tenant_id(), "default");
    }

    #[test]
    fn rbac_scope_deny_all_empty_tenant_and_untrusted_validation() {
        // Explicit unrestricted admin scope remains supported and identifiable.
        let admin = RbacScope::unrestricted();
        assert!(admin.is_unrestricted());
        assert!(admin.require_tenant().is_err());
        assert!(admin.allows_tenant("default"));
        assert!(admin.allows_tenant("tenant-a"));
        assert!(admin.allows_segment("tenant-a", &[1, 2]));

        // Fail-closed deny_all() rejects EVERY tenant (including empty and "default") and source.
        let deny = RbacScope::deny_all();
        assert!(!deny.is_unrestricted());
        assert!(deny.is_source_restricted());
        assert!(deny.require_tenant().is_err());
        assert!(!deny.allows_tenant(""));
        assert!(!deny.allows_tenant("default"));
        assert!(!deny.allows_tenant("tenant-a"));
        assert!(!deny.allows(0));
        assert!(!deny.allows(1));
        assert!(!deny.allows_segment("default", &[1]));
        assert!(!deny.allows_segment("", &[]));

        // Serde round-trip of deny_all() MUST remain fail-closed.
        let deny_json = serde_json::to_string(&deny).expect("serialize deny_all");
        let deny_rt: RbacScope = serde_json::from_str(&deny_json).expect("deserialize deny_all");
        assert_eq!(deny_rt, deny);
        assert!(!deny_rt.allows_tenant(""));
        assert!(!deny_rt.allows_tenant("default"));
        assert!(!deny_rt.allows(1));

        // Empty or whitespace-only tenant_id ALWAYS returns false from allows_tenant (never "" == "").
        for blank in ["", " ", "\t\n"] {
            let empty_scope = RbacScope {
                tenant_id: Some(blank.to_string()),
                allowed_source_type_ids: None,
                denied_source_type_ids: Vec::new(),
                segment_row_masks: None,
            };
            assert!(!empty_scope.is_unrestricted());
            assert!(empty_scope.require_tenant().is_err());
            assert!(!empty_scope.allows_tenant(""));
            assert!(!empty_scope.allows_tenant(blank));
            assert!(!empty_scope.allows_tenant("default"));
            assert!(!empty_scope.allows_segment(blank, &[1]));
            assert!(!empty_scope.allows_segment("", &[]));
        }

        // Untrusted request helpers fail closed on missing, null, blank, or control-char tenant_id.
        assert!(RbacScope::from_untrusted_request(None, None, Vec::new()).is_err());
        assert!(RbacScope::from_untrusted_request(Some(""), None, Vec::new()).is_err());
        assert!(RbacScope::from_untrusted_request(Some("   "), None, Vec::new()).is_err());
        assert!(RbacScope::from_untrusted_request(Some("tenant\na"), None, Vec::new()).is_err());
        assert!(RbacScope::from_untrusted_json("{}").is_err());
        assert!(RbacScope::from_untrusted_json(r#"{"tenant_id": null}"#).is_err());
        assert!(RbacScope::from_untrusted_json(r#"{"tenant_id": ""}"#).is_err());
        assert!(RbacScope::from_untrusted_json(r#"{"tenant_id": "   "}"#).is_err());

        // Valid untrusted request trims tenant_id and enforces strict tenant + source boundaries.
        let scoped = RbacScope::from_untrusted_request(Some("  tenant-alpha  "), Some(vec![7]), vec![9])
            .expect("valid untrusted scope");
        assert!(!scoped.is_unrestricted());
        assert_eq!(scoped.require_tenant(), Ok("tenant-alpha"));
        assert!(scoped.allows_tenant("tenant-alpha"));
        assert!(scoped.allows_tenant("Tenant-Alpha"));
        assert!(scoped.allows_tenant("TENANT-ALPHA"));
        assert!(!scoped.allows_tenant(" tenant-alpha "));
        assert!(!scoped.allows_tenant("tenant-beta"));
        assert!(!scoped.allows_tenant(""));
        assert!(scoped.allows(7));
        assert!(!scoped.allows(8));
        assert!(!scoped.allows(9));
        assert!(scoped.allows_segment("tenant-alpha", &[7]));
        assert!(!scoped.allows_segment("tenant-alpha", &[]));

        let from_json = RbacScope::from_untrusted_json(
            r#"{"tenant_id":"tenant-beta","allowed_source_type_ids":[3],"denied_source_type_ids":[4]}"#,
        )
        .expect("valid untrusted JSON");
        assert_eq!(from_json.require_tenant(), Ok("tenant-beta"));
        assert!(from_json.allows_segment("tenant-beta", &[3]));
        assert!(!from_json.allows_segment("tenant-alpha", &[3]));
    }

    #[test]
    fn segment_row_mask_fails_closed_on_content_identity_mismatch() {
        let mut visible_cols = std::collections::HashSet::new();
        visible_cols.insert("actor.user.name".to_string());
        let real_mask = std::sync::Arc::new(SegmentRowMask {
            stripes: vec![StripeRowMask::AllVisible],
            visible_rows: 42,
            visible_columns: Some(std::sync::Arc::new(visible_cols)),
        });
        let expected_sha = [0xAB; 32];
        let mut map = SegmentRowMaskMap::new();
        map.insert("seg-001".to_string(), (4096, expected_sha, real_mask.clone()));
        let scope = RbacScope::unrestricted().with_segment_row_masks(map);

        // Unregistered segment returns None (unmasked).
        assert!(scope.segment_row_mask("seg-other", 4096, expected_sha).is_none());
        assert!(!scope.has_segment_row_mask("seg-other", 4096, expected_sha));

        // Exact (segment_id, file_len, sha256) match returns the attached mask.
        let hit = scope
            .segment_row_mask("seg-001", 4096, expected_sha)
            .expect("exact match returns mask");
        assert_eq!(hit.visible_rows, 42);
        assert!(hit.is_row_visible(0, 0));

        // Mismatched file_len fails CLOSED with an all-hidden mask (NEVER None!).
        let bad_len = scope
            .segment_row_mask("seg-001", 8192, expected_sha)
            .expect("file_len mismatch must fail closed with all-hidden mask");
        assert_eq!(bad_len.visible_rows, 0);
        assert!(bad_len.stripes.is_empty());
        assert_eq!(*bad_len.stripe(0), StripeRowMask::AllHidden);
        assert!(!bad_len.is_row_visible(0, 0));
        assert!(bad_len
            .visible_columns
            .as_ref()
            .is_some_and(|c| c.is_empty()));
        assert!(scope.has_segment_row_mask("seg-001", 8192, expected_sha));

        // Mismatched sha256 also fails CLOSED with an all-hidden mask.
        let bad_sha = scope
            .segment_row_mask("seg-001", 4096, [0xCD; 32])
            .expect("sha256 mismatch must fail closed with all-hidden mask");
        assert_eq!(bad_sha.visible_rows, 0);
        assert!(!bad_sha.is_row_visible(0, 0));
        assert!(scope.has_segment_row_mask("seg-001", 4096, [0xCD; 32]));
    }

    #[test]
    fn p0_3_two_tier_lookup_merges_hot_ram_fragment_with_spilled_disk_record() {
        #[derive(Debug)]
        struct TestDisk {
            rows: std::collections::HashMap<(String, PrevalenceEntityKind, String), PrevalenceRecord>,
            counts: [u64; PrevalenceEntityKind::COUNT],
            built_at: i64,
        }
        impl PrevalenceDiskLookup for TestDisk {
            fn lookup_for_tenant(
                &self,
                tenant_id: &str,
                kind: PrevalenceEntityKind,
                normalized_value: &str,
            ) -> Option<PrevalenceRecord> {
                self.rows
                    .get(&(
                        tenant_id.to_string(),
                        kind,
                        normalized_value.to_ascii_lowercase(),
                    ))
                    .cloned()
            }
            fn entry_count(&self) -> u64 {
                self.rows.len() as u64
            }
            fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT] {
                self.counts
            }
            fn file_bytes(&self) -> u64 {
                4096
            }
            fn erasure_generation(&self) -> u64 {
                1
            }
            fn file_sha256(&self) -> &str {
                "test-disk-sha"
            }
            fn built_at_ms(&self) -> i64 {
                self.built_at
            }
        }

        let day1 = 1_700_000_000_000i64;
        let day10 = day1 + 9 * MS_PER_DAY;
        let day11 = day1 + 10 * MS_PER_DAY;

        let mut disk_rows = std::collections::HashMap::new();
        let mut disk_counts = [0u64; PrevalenceEntityKind::COUNT];
        // Spilled entity observed on 15 hosts over Days 1..10.
        disk_rows.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::Domain,
                "common.example.com".to_string(),
            ),
            PrevalenceRecord {
                host_count: 15,
                is_exact: true,
                first_seen_ms: day1,
                last_seen_ms: day10,
                event_count: 42,
            },
        );
        disk_counts[PrevalenceEntityKind::Domain.wire_tag() as usize] += 1;
        // Tied host_count case (disk approx, ram exact) -> is_exact must become false (ram && disk).
        disk_rows.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::ProcessName,
                "curl".to_string(),
            ),
            PrevalenceRecord {
                host_count: 20,
                is_exact: false,
                first_seen_ms: day1,
                last_seen_ms: day10,
                event_count: 100,
            },
        );
        disk_counts[PrevalenceEntityKind::ProcessName.wire_tag() as usize] += 1;

        let disk: std::sync::Arc<dyn PrevalenceDiskLookup> = std::sync::Arc::new(TestDisk {
            rows: disk_rows,
            counts: disk_counts,
            built_at: day10,
        });
        assert_eq!(disk.built_at_ms(), day10);

        let mut tenant_entries = std::collections::HashMap::new();
        // Re-observed in hot RAM on Day 11 on 1 host -> MUST NOT shadow disk host_count=15!
        tenant_entries.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::Domain,
                "common.example.com".to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: day11,
                last_seen_ms: day11,
                event_count: 2,
            },
        );
        // Tie host_count=20 with ram is_exact=true, disk is_exact=false, ram first_seen_ms=0.
        tenant_entries.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::ProcessName,
                "curl".to_string(),
            ),
            PrevalenceRecord {
                host_count: 20,
                is_exact: true,
                first_seen_ms: 0,
                last_seen_ms: day11,
                event_count: 120,
            },
        );

        let snap = PrevalenceSnapshot {
            built_at_ms: day11,
            window_days: 30,
            tenant_entries,
            ..Default::default()
        }
        .with_disk_index(Some(disk));

        let merged = snap
            .lookup_record_for_tenant("tenant-a", PrevalenceEntityKind::Domain, "common.example.com")
            .expect("merged record");
        assert_eq!(merged.host_count, 15, "hot RAM fragment must not downgrade spilled host_count to novel=1");
        assert!(merged.is_exact);
        assert_eq!(merged.first_seen_ms, day1, "earliest positive first_seen_ms must win");
        assert_eq!(merged.last_seen_ms, day11, "latest last_seen_ms must win");
        assert_eq!(merged.event_count, 42, "max event_count must win");
        assert_eq!(merged.rarity_label(), "uncommon");

        let tied = snap
            .lookup_record_for_tenant("tenant-a", PrevalenceEntityKind::ProcessName, "curl")
            .expect("tied record");
        assert_eq!(tied.host_count, 20);
        assert!(!tied.is_exact, "equal host_count merges is_exact conservatively via &&");
        assert_eq!(tied.first_seen_ms, day1, "zero first_seen_ms ignored in favor of positive value");
        assert_eq!(tied.last_seen_ms, day11);
        assert_eq!(tied.event_count, 120);
    }

    #[test]
    fn shared_disk_index_swaps_zero_copy_and_updates_tracks_kind_immediately() {
        #[derive(Debug)]
        struct MiniDisk {
            kind: PrevalenceEntityKind,
            val: String,
        }
        impl PrevalenceDiskLookup for MiniDisk {
            fn lookup_for_tenant(
                &self,
                tenant_id: &str,
                kind: PrevalenceEntityKind,
                normalized_value: &str,
            ) -> Option<PrevalenceRecord> {
                if tenant_id == "t1" && kind == self.kind && normalized_value == self.val {
                    Some(PrevalenceRecord {
                        host_count: 9,
                        is_exact: true,
                        first_seen_ms: 1_000,
                        last_seen_ms: 2_000,
                        event_count: 15,
                    })
                } else {
                    None
                }
            }
            fn entry_count(&self) -> u64 {
                1
            }
            fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT] {
                let mut c = [0u64; PrevalenceEntityKind::COUNT];
                c[self.kind.wire_tag() as usize] = 1;
                c
            }
            fn file_bytes(&self) -> u64 {
                128
            }
            fn erasure_generation(&self) -> u64 {
                3
            }
            fn file_sha256(&self) -> &str {
                "mini-sha"
            }
        }

        let slot: std::sync::Arc<
            arc_swap::ArcSwap<Option<std::sync::Arc<dyn PrevalenceDiskLookup>>>,
        > = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(None));

        let mut tenant_entries = std::collections::HashMap::new();
        tenant_entries.insert(
            (
                "t1".to_string(),
                PrevalenceEntityKind::Domain,
                "ram.example.com".to_string(),
            ),
            PrevalenceRecord {
                host_count: 4,
                is_exact: true,
                first_seen_ms: 500,
                last_seen_ms: 600,
                event_count: 4,
            },
        );
        let snap = PrevalenceSnapshot {
            tenant_entries,
            ..Default::default()
        }
        .with_shared_disk_index(std::sync::Arc::clone(&slot));

        // Prime tracked_kinds_cache BEFORE attaching a disk index.
        assert!(snap.tracks_kind(PrevalenceEntityKind::Domain));
        assert!(!snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        assert!(snap.active_disk_index().is_none());

        // Swap in a disk index tracking ProcessName: tracks_kind() must flip to true immediately!
        let disk: std::sync::Arc<dyn PrevalenceDiskLookup> = std::sync::Arc::new(MiniDisk {
            kind: PrevalenceEntityKind::ProcessName,
            val: "powershell.exe".to_string(),
        });
        assert_eq!(disk.built_at_ms(), 0, "default trait impl returns 0");
        slot.store(std::sync::Arc::new(Some(disk)));

        assert!(snap.active_disk_index().is_some());
        assert!(snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        assert!(!snap.tracks_kind(PrevalenceEntityKind::WebSrcIp));
        assert_eq!(
            snap.lookup_record_for_tenant("t1", PrevalenceEntityKind::ProcessName, "powershell.exe")
                .expect("disk hit via shared slot")
                .host_count,
            9
        );

        // Clear shared slot (GDPR): tracks_kind(ProcessName) must immediately return false!
        slot.store(std::sync::Arc::new(None));
        assert!(snap.active_disk_index().is_none());
        assert!(!snap.tracks_kind(PrevalenceEntityKind::ProcessName));
        assert!(snap
            .lookup_record_for_tenant("t1", PrevalenceEntityKind::ProcessName, "powershell.exe")
            .is_none());
    }

    #[test]
    fn p3_17_prevalence_disk_key_hash_length_prefixes_tenant_and_matches_heap_path() {
        assert!(PrevalenceEntityKind::FileHash.is_legacy_v260());
        assert!(PrevalenceEntityKind::Domain.is_legacy_v260());
        assert!(PrevalenceEntityKind::DestIp.is_legacy_v260());
        assert!(!PrevalenceEntityKind::RegisteredDomain.is_legacy_v260());
        assert!(!PrevalenceEntityKind::SrcIp.is_legacy_v260());
        assert!(!PrevalenceEntityKind::WebSrcIp.is_legacy_v260());
        assert!(!PrevalenceEntityKind::ProcessName.is_legacy_v260());
        assert!(!PrevalenceEntityKind::ParentChildProcess.is_legacy_v260());

        // Embedded NUL + hash_tag in tenant must not collide with a shorter tenant + different value.
        let h_a = prevalence_disk_key_hash("a\0\x02\0b", PrevalenceEntityKind::FileHash, "c");
        let h_b = prevalence_disk_key_hash("a", PrevalenceEntityKind::Domain, "b\0\x01\0c");
        assert_ne!(h_a, h_b);

        // Case-insensitive value normalization and whitespace trimming remain deterministic.
        assert_eq!(
            prevalence_disk_key_hash("  tenant-1 ", PrevalenceEntityKind::Domain, "Example.COM"),
            prevalence_disk_key_hash("tenant-1", PrevalenceEntityKind::Domain, "example.com")
        );
        assert_eq!(
            prevalence_disk_key_hash("Acme", PrevalenceEntityKind::Domain, "Example.COM"),
            prevalence_disk_key_hash("acme", PrevalenceEntityKind::Domain, "example.com")
        );
        assert_eq!(
            prevalence_disk_key_hash("", PrevalenceEntityKind::Domain, "a.test"),
            prevalence_disk_key_hash("default", PrevalenceEntityKind::Domain, "a.test")
        );

        // Legacy mixed-case RAM prevalence snapshot (`"Acme"`) matches normalized `"acme"` lookup
        // and still isolates `"globex"`.
        let mut legacy_entries = std::collections::HashMap::new();
        legacy_entries.insert(
            (
                "Acme".to_string(),
                PrevalenceEntityKind::Domain,
                "known.acme.test".to_string(),
            ),
            PrevalenceRecord {
                host_count: 12,
                is_exact: true,
                first_seen_ms: 1000,
                last_seen_ms: 2000,
                event_count: 50,
            },
        );
        let snap = PrevalenceSnapshot {
            tenant_entries: legacy_entries,
            ..PrevalenceSnapshot::default()
        };
        assert_eq!(
            snap.lookup_for_tenant("acme", PrevalenceEntityKind::Domain, "known.acme.test")
                .map(|r| r.host_count),
            Some(12),
            "normalized 'acme' lookup must match legacy mixed-case 'Acme' RAM entry"
        );
        assert_eq!(
            snap.lookup_record_for_tenant("acme", PrevalenceEntityKind::Domain, "known.acme.test")
                .map(|r| r.host_count),
            Some(12)
        );
        assert!(
            snap.lookup_record_for_tenant("globex", PrevalenceEntityKind::Domain, "known.acme.test")
                .is_none(),
            "foreign tenant must remain isolated"
        );

        // Keys > 384 bytes (heap path) remain deterministic and distinct from truncated prefixes.
        let long_val = "x".repeat(400);
        let h_long_upper =
            prevalence_disk_key_hash("tenant-long", PrevalenceEntityKind::Domain, &long_val.to_ascii_uppercase());
        let h_long_lower =
            prevalence_disk_key_hash("tenant-long", PrevalenceEntityKind::Domain, &long_val);
        assert_eq!(h_long_upper, h_long_lower);
        assert_ne!(
            h_long_lower,
            prevalence_disk_key_hash("tenant-long", PrevalenceEntityKind::Domain, &long_val[..360])
        );
    }

    #[test]
    fn fable_p2_web_src_ip_anti_spoofing_direct_public_and_rightmost_xff() {
        use serde_json::json;

        // 1. Direct public peer `src_endpoint.ip` beats spoofed `X-Forwarded-For` header!
        let direct_public = json!({
            "class_uid": 4002,
            "src_endpoint": { "ip": "198.51.100.10" },
            "http_request": { "x_forwarded_for": "203.0.113.99, 198.51.100.20" }
        });
        assert_eq!(
            extract_web_src_ip(direct_public.as_object().unwrap()).as_deref(),
            Some("198.51.100.10"),
            "direct public peer IP must win over spoofable X-Forwarded-For"
        );

        // 2. Behind private proxy (`10.0.0.5`), select RIGHTMOST public hop (ignore spoofed leftmost!).
        let behind_private_lb = json!({
            "class_uid": 4002,
            "src_endpoint": { "ip": "10.0.0.5" },
            "http_request": { "x_forwarded_for": "198.51.100.1, 203.0.113.50, 10.1.2.3" }
        });
        assert_eq!(
            extract_web_src_ip(behind_private_lb.as_object().unwrap()).as_deref(),
            Some("203.0.113.50"),
            "behind private LB, rightmost public XFF hop must win over spoofed leftmost hop"
        );

        // 3. Behind loopback (`127.0.0.1`) with JSON array XFF: select rightmost public hop!
        let behind_loopback_arr = json!({
            "class_uid": 4006,
            "src_endpoint": { "ip": "127.0.0.1" },
            "http_request": { "x_forwarded_for": ["198.51.100.1", "203.0.113.50", "10.0.0.2"] }
        });
        assert!(is_web_prevalence_event(4006, behind_loopback_arr.as_object().unwrap()));
        assert_eq!(
            extract_web_src_ip(behind_loopback_arr.as_object().unwrap()).as_deref(),
            Some("203.0.113.50")
        );

        // 4. Missing `src_endpoint.ip` with single public XFF hop works cleanly.
        let missing_src = json!({
            "class_uid": 4002,
            "http_request": { "x_forwarded_for": "10.0.0.1, 203.0.113.77" }
        });
        assert_eq!(
            extract_web_src_ip(missing_src.as_object().unwrap()).as_deref(),
            Some("203.0.113.77")
        );
    }

    #[test]
    fn normalize_prevalence_domain_rejects_sysmon_dash_and_placeholders() {
        for bad in ["", "-", "--", "unknown", "(none)", "null", "N/A", "localhost", "10.0.0.1", "bad\x00host"] {
            assert_eq!(
                normalize_prevalence_domain(bad),
                None,
                "expected None for placeholder/non-domain {bad:?}"
            );
        }
        assert_eq!(
            normalize_prevalence_domain("API.Example.COM.").as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn prevalence_rarity_label_for_threshold_and_tracking_flags_roundtrip() {
        let rec7 = PrevalenceRecord {
            host_count: 7,
            is_exact: true,
            first_seen_ms: 1_000,
            last_seen_ms: 2_000,
            event_count: 14,
        };
        assert_eq!(rec7.rarity_label_for_threshold(3), "uncommon");
        assert_eq!(rec7.rarity_label_for_threshold(7), "uncommon");
        assert_eq!(rec7.rarity_label_for_threshold(8), "rare");
        assert_eq!(rec7.rarity_label_for_threshold(10), "rare");

        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(0, 3), "novel");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(1, 3), "novel");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(2, 3), "rare");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(3, 3), "uncommon");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(16, 3), "uncommon");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(17, 3), "common");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(30, 10), "uncommon");
        assert_eq!(PrevalenceRecord::rarity_label_for_host_count(31, 10), "common");

        let flags = PrevalenceTrackingFlags::new(true, false, true);
        assert!(flags.allows_kind(PrevalenceEntityKind::FileHash));
        assert!(!flags.allows_kind(PrevalenceEntityKind::Domain));
        assert!(!flags.allows_kind(PrevalenceEntityKind::RegisteredDomain));
        assert!(flags.allows_kind(PrevalenceEntityKind::DestIp));
        assert!(flags.allows_kind(PrevalenceEntityKind::SrcIp));
        assert!(flags.allows_kind(PrevalenceEntityKind::WebSrcIp));
        assert!(flags.allows_kind(PrevalenceEntityKind::ProcessName));
        assert!(flags.allows_kind(PrevalenceEntityKind::ParentChildProcess));

        let rt = PrevalenceRuntimeSettings::new(10, flags);
        assert_eq!(PrevalenceRuntimeSettings::unpack(rt.pack()), rt);
        // Zero threshold clamps safely to 1.
        assert_eq!(
            PrevalenceRuntimeSettings::new(0, PrevalenceTrackingFlags::ALL).rarity_threshold,
            1
        );
    }
}




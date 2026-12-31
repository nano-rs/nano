// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded LRU memo of VRL compile verdicts for the render path.
//!
//! Every Vector config publication re-renders every deployed source, and the
//! render-time safety checks (stored-text quarantine, the deploy guard's
//! allowlist compile of each tenant remap and condition) compile the same
//! 20–60 KB parser programs again each time. A verdict is a pure function of
//! the source text and the function allowlist, so it is cached under
//! `sha256(allowlist tag ‖ kind ‖ 0 ‖ source)`: a verdict is only ever reused
//! for byte-identical source checked by the same kind of check against the
//! same allowlist. The cache is size-bounded with least-recently-used
//! eviction.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use sha2::{Digest, Sha256};

/// Verdicts kept per process; one entry per distinct (check, source) pair.
pub(crate) const VERDICT_MEMO_CAPACITY: usize = 1024;

type Key = [u8; 32];
type Verdict = Result<(), String>;

/// The `vrl` crate this binary compiles with (checked against Cargo.lock by
/// `vrl_verdict_memo_tests`). Part of [`VALIDATOR_TAG`]: a compiler upgrade
/// may change what compiles.
pub(crate) const VRL_CRATE_VERSION: &str = "0.38.0";

/// Fingerprint of everything a compile verdict depends on besides the source
/// text (NAN-5889 review): the function registry and its sorted allowlist, the
/// validator's safety rules ([`super::validator::safety_rules_fingerprint`]),
/// the `vrl` compiler version and this crate's version. Every verdict cache
/// keys on it, so a verdict never outlives a change to any of them.
pub(crate) static VALIDATOR_TAG: LazyLock<Key> = LazyLock::new(|| {
    let mut names: Vec<&'static str> = crate::parsers::vrl_functions::parser_vrl_functions()
        .iter()
        .map(|f| f.identifier())
        .collect();
    names.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(b"nano-vrl-verdict-v2\0registry=parser\0");
    for name in names {
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
    }
    super::validator::safety_rules_fingerprint(&mut hasher);
    hasher.update(b"vrl=");
    hasher.update(VRL_CRATE_VERSION.as_bytes());
    hasher.update(b"\0nanosiem-core=");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.finalize().into()
});

static GLOBAL: LazyLock<VerdictMemo> =
    LazyLock::new(|| VerdictMemo::new(VERDICT_MEMO_CAPACITY, *VALIDATOR_TAG));

/// Memoize `check` for `(kind, src)` in the process-wide memo.
pub(crate) fn verdict(kind: &str, src: &str, check: impl FnOnce() -> Verdict) -> Verdict {
    GLOBAL.get_or_check(kind, src, check)
}

/// Whether `(kind, src)` is known to pass.
pub(crate) fn passed(kind: &str, src: &str) -> bool {
    GLOBAL.known(kind, src).is_some_and(|verdict| verdict.is_ok())
}

/// A worker process found that `(kind, src)` passes.
pub(crate) fn record_pass(kind: &str, src: &str) {
    let _ = verdict(kind, src, || Ok(()));
}

/// The kind of verdict "this exact text compiles as a parser program": the
/// parser function set, nothing read-only. The deploy guard asks for it, and
/// the validator records it when it has just run that same compile
/// ([`record_parser_compile`]). Any other function set or compile mode is
/// another kind.
pub(crate) const PARSER_COMPILE: &str = "guard-tenant-remap";

/// NAN-6180: `src` has just compiled as [`PARSER_COMPILE`] describes, so a
/// cold deploy does not compile it a second time. Only a pass is recorded: a
/// refusal is rendered differently by each check.
pub(crate) fn record_parser_compile(src: &str) {
    let _ = verdict(PARSER_COMPILE, src, || Ok(()));
}

/// A bounded LRU map from a (tag, kind, source) digest to its verdict.
pub(crate) struct VerdictMemo {
    capacity: usize,
    tag: Key,
    inner: Mutex<Entries>,
}

struct Entries {
    map: HashMap<Key, (Verdict, u64)>,
    tick: u64,
}

impl VerdictMemo {
    pub(crate) fn new(capacity: usize, tag: Key) -> Self {
        Self {
            capacity: capacity.max(1),
            tag,
            inner: Mutex::new(Entries {
                map: HashMap::new(),
                tick: 0,
            }),
        }
    }

    fn key(&self, kind: &str, src: &str) -> Key {
        let mut hasher = Sha256::new();
        hasher.update(self.tag);
        hasher.update(kind.as_bytes());
        hasher.update([0u8]);
        hasher.update(src.as_bytes());
        hasher.finalize().into()
    }

    /// The cached verdict for `(kind, src)`.
    fn known(&self, kind: &str, src: &str) -> Option<Verdict> {
        let key = self.key(kind, src);
        let mut entries = self.inner.lock().ok()?;
        entries.tick += 1;
        let tick = entries.tick;
        let (verdict, used) = entries.map.get_mut(&key)?;
        *used = tick;
        Some(verdict.clone())
    }

    /// The cached verdict for `(kind, src)`, or run `check` and cache it. The
    /// lock is not held while `check` runs, so concurrent misses may both
    /// compile; they store the same verdict.
    pub(crate) fn get_or_check(&self, kind: &str, src: &str, check: impl FnOnce() -> Verdict) -> Verdict {
        if let Some(verdict) = self.known(kind, src) {
            return verdict;
        }
        let key = self.key(kind, src);
        let verdict = check();
        if let Ok(mut entries) = self.inner.lock() {
            if entries.map.len() >= self.capacity && !entries.map.contains_key(&key) {
                if let Some(oldest) = entries
                    .map
                    .iter()
                    .min_by_key(|(_, (_, used))| *used)
                    .map(|(k, _)| *k)
                {
                    entries.map.remove(&oldest);
                }
            }
            entries.tick += 1;
            let tick = entries.tick;
            entries.map.insert(key, (verdict.clone(), tick));
        }
        verdict
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().map(|e| e.map.len()).unwrap_or(0)
    }
}

#[cfg(test)]
#[path = "vrl_verdict_memo_tests.rs"]
mod tests;

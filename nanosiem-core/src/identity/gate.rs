// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pre-emission normalizer check for identity pulls (NAN-3483).
//!
//! The `nano_enrich` lane is asynchronous after its durable disk handoff: a record the lane's
//! `enrichment_normalize_<source>` transform aborts on is dead-lettered inside
//! Vector and the sync never hears about it. On open core that let an Okta
//! sync report `completed` while every record was dropped.
//!
//! The gate runs the same normalizer the lane runs (the imported, enabled
//! parser for the source, else the built-in one) over each record as it is
//! emitted, and counts the ones the lane will dead-letter with the first
//! reason. It does not filter: every record still traverses Vector, which
//! does the real normalizing. The sync status is derived from the counts by
//! [`verdict`].

/// What an enrichment normalizer makes of a page of identity records
/// (NAN-3483).
///
/// Implemented by `nanosiem_parsers` so `nanosiem-core` keeps zero upward
/// dependency on the VRL compiler crate.
#[async_trait::async_trait]
pub trait IdentityNormalizer: std::fmt::Debug + Send + Sync {
    /// Run the program on every record. `Err` means the program could not be
    /// run to its end (its time or memory limit, no free worker), which is not
    /// a verdict about any record.
    async fn check(&self, records: &[serde_json::Value]) -> Result<NormalizerCheck, String>;
}

/// The verdict on one page.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NormalizerCheck {
    /// Records the program aborts on.
    pub rejected: u64,
    /// The dead-letter reason of the first one.
    pub first_reason: Option<String>,
}

/// Compiler port that turns an enrichment `normalize_vrl` program into an
/// [`IdentityNormalizer`].
#[async_trait::async_trait]
pub trait IdentityNormalizerCompiler: Send + Sync {
    /// `origin` decides where the program runs: a built-in one is part of this
    /// binary, an imported one is somebody's text and must be isolated
    /// (NAN-6314).
    async fn compile(
        &self,
        normalize_vrl: &str,
        origin: &NormalizerOrigin,
    ) -> Result<Box<dyn IdentityNormalizer>, String>;
}

/// Where a gate's normalizer came from, for status messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizerOrigin {
    /// An imported, enabled enrichment parser (by name).
    Imported(String),
    /// The built-in normalizer compiled into the binary.
    Builtin,
}

impl std::fmt::Display for NormalizerOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Imported(name) => write!(f, "imported parser {name}"),
            Self::Builtin => f.write_str("built-in"),
        }
    }
}

/// Runs one source's normalizer over records before they are emitted.
#[derive(Debug)]
pub struct IdentityRecordGate {
    transform: String,
    origin: NormalizerOrigin,
    normalizer: Box<dyn IdentityNormalizer>,
}

impl IdentityRecordGate {
    /// Compile `normalize_vrl` for `source` using `compiler`. An error names
    /// the source so a broken normalizer fails the sync loudly instead of
    /// dead-lettering every record.
    pub async fn new(
        source: &str,
        origin: NormalizerOrigin,
        normalize_vrl: &str,
        compiler: &dyn IdentityNormalizerCompiler,
    ) -> Result<Self, String> {
        let normalizer = compiler.compile(normalize_vrl, &origin).await.map_err(|e| {
            format!("identity normalizer for source '{source}' ({origin}) does not compile: {e}")
        })?;
        Ok(Self {
            transform: format!("enrichment_normalize_{source}"),
            origin,
            normalizer,
        })
    }

    /// The lane transform this gate mirrors (`enrichment_normalize_<source>`).
    pub fn transform(&self) -> &str {
        &self.transform
    }

    pub fn origin(&self) -> &NormalizerOrigin {
        &self.origin
    }

    /// Count, in `tally`, how many of `records` the lane's normalizer will
    /// dead-letter, and remember the first reason. Records are NOT filtered:
    /// every record still goes through Vector, the ingest path, which does
    /// the real normalizing and dead-lettering; this only predicts it so the
    /// sync status is honest. Records must already carry the lane tags
    /// (`kind`/`source`/`provider_id`) the normalizer reads.
    ///
    /// `Err` names the normalizer that could not finish; the sync fails with it.
    pub async fn tally(
        &self,
        records: &[serde_json::Value],
        tally: &mut SyncTally,
    ) -> Result<(), String> {
        let check = self
            .normalizer
            .check(records)
            .await
            .map_err(|e| format!("{} ({}) could not run: {e}", self.transform, self.origin))?;
        tally.total += records.len() as u64;
        tally.dead_lettered += check.rejected;
        if tally.first_reason.is_none() {
            tally.first_reason = check.first_reason;
        }
        Ok(())
    }
}

/// Record counts of one sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncTally {
    /// Records fetched from the provider.
    pub total: u64,
    /// Records the lane's normalizer will dead-letter.
    pub dead_lettered: u64,
    /// Why the first rejected record was rejected.
    pub first_reason: Option<String>,
}

impl SyncTally {
    /// Records the lane's normalizer will map into the directory.
    pub fn synced(&self) -> u64 {
        self.total.saturating_sub(self.dead_lettered)
    }
}

/// The status a finished sync is recorded with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncVerdict {
    /// Every record was emitted (or the directory is empty).
    Completed,
    /// Some records were dead-lettered; the message says how many and why.
    Partial(String),
    /// Every record was dead-lettered.
    Failed(String),
}

impl SyncVerdict {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Partial(_) => "partial",
            Self::Failed(_) => "failed",
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Completed => None,
            Self::Partial(m) | Self::Failed(m) => Some(m),
        }
    }
}

/// Derive the sync status from its counts: any dead-lettered record makes it
/// `partial`; all of them make it `failed`.
pub fn verdict(tally: &SyncTally, gate: &IdentityRecordGate) -> SyncVerdict {
    if tally.dead_lettered == 0 {
        return SyncVerdict::Completed;
    }
    let reason = tally.first_reason.as_deref().unwrap_or("unknown reason");
    let by = format!("{} ({})", gate.transform(), gate.origin());
    if tally.dead_lettered >= tally.total {
        SyncVerdict::Failed(format!(
            "all {} records dead-lettered by {by}; first reason: {reason}",
            tally.total
        ))
    } else {
        SyncVerdict::Partial(format!(
            "{} of {} records dead-lettered by {by}; first reason: {reason}",
            tally.dead_lettered, tally.total
        ))
    }
}

// Full VRL compilation & built-in normalizer tests live in
// `nanosiem-parsers/tests/identity_gate.rs` alongside `CompiledNormalizer`.

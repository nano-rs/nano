// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6180: where a routed parser's events leave the router.
//!
//! `source_router` is a Vector `route`: it runs every route's condition on
//! every event. With one route per parser, 61 parsers cost each event over 60
//! VRL programs, more than parsing it. From [`BUCKETED_FROM`] parsers on, the
//! router has two levels instead:
//!
//! * `source_router` keeps `generic` and the `<name>-token_bound` routes, and
//!   has one route `b<k>` for each of up to [`BUCKETS`] buckets;
//! * `source_router-b<k>` routes the bucket's events to its parsers.
//!
//! Rules the render relies on:
//!
//! * A parser's bucket is a pure function of its safe name. Adding, removing
//!   or activating a source changes `source_router` and one bucket router;
//!   the other parsers keep their input.
//! * Crossing [`BUCKETED_FROM`] changes every routed parser's input once. The
//!   count includes parked sources (NAN-5132), so staging a source makes that
//!   change and activating it stays small.
//! * Ids contain `-`, which [`nanosiem_core::vector_naming::safe_name`] never
//!   produces, so they cannot collide with a parser's components.

use super::VectorConfigManager;
use crate::parsers::types::Parser;

/// Routed parsers from which the two-level router pays for its extra hop.
pub(super) const BUCKETED_FROM: usize = 16;
/// First-level buckets. Every event costs about `BUCKETS + parsers / BUCKETS`
/// conditions, so 8 suits 16 to a few hundred parsers.
pub(super) const BUCKETS: u32 = 8;
/// Every bucket router's component id starts with this.
pub(super) const BUCKET_ROUTER_PREFIX: &str = "source_router-b";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouterLayout {
    /// `source_router.<safe_name>`.
    Flat,
    /// `source_router-b<k>.<safe_name>`.
    Bucketed,
}

impl RouterLayout {
    /// The layout for a deploy set. The router writers and the parser files
    /// must be given the same set.
    pub(super) fn of(manager: &VectorConfigManager, log_parsers: &[Parser]) -> Self {
        let routed = log_parsers
            .iter()
            .filter(|p| p.enabled && p.kind != "enrichment" && manager.is_router_fed(p))
            .count();
        if routed >= BUCKETED_FROM {
            Self::Bucketed
        } else {
            Self::Flat
        }
    }

    /// The router output a parser's chain reads.
    pub(super) fn input(self, safe_name: &str) -> String {
        match self {
            Self::Flat => format!("source_router.{safe_name}"),
            Self::Bucketed => format!("{BUCKET_ROUTER_PREFIX}{}.{safe_name}", bucket(safe_name)),
        }
    }
}

/// FNV-1a of the safe name. Written out because the value decides component
/// ids on disk: it must not change with a toolchain or a dependency.
pub(super) fn bucket(safe_name: &str) -> u32 {
    let hash = safe_name.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    (hash ^ (hash >> 16)) % BUCKETS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::vector_config::source_router_parity_tests::{parser, shipped};

    /// The bucket decides component ids and inputs on disk, on every replica:
    /// a changed value rewires a customer's whole tree on upgrade.
    #[test]
    fn a_parsers_bucket_never_changes() {
        let got: Vec<u32> = ["okta", "aws_cloudtrail", "cisco_asa", "", "a"].map(bucket).into();
        assert_eq!(got, [7, 0, 2, 1, 0]);
    }

    /// No bucket holds so many shipped parsers that it costs like a flat router.
    #[test]
    fn shipped_parsers_spread_over_the_buckets() {
        let (parsers, _) = shipped();
        let mut sizes = [0usize; BUCKETS as usize];
        for p in &parsers {
            sizes[bucket(&VectorConfigManager::safe_name(&p.name)) as usize] += 1;
        }
        let max = *sizes.iter().max().unwrap();
        assert!(max <= 2 * parsers.len() / BUCKETS as usize, "{sizes:?}");
    }

    #[test]
    fn the_layout_counts_router_fed_enabled_sources_parked_or_not() {
        let manager = VectorConfigManager::new("/nonexistent");
        let mut set: Vec<Parser> = (0..BUCKETED_FROM).map(|i| parser(&format!("p{i}"), "http", &[])).collect();
        assert_eq!(RouterLayout::of(&manager, &set), RouterLayout::Bucketed);
        assert_eq!(RouterLayout::of(&manager, &set[1..]), RouterLayout::Flat);
        set[0].enabled = false;
        assert_eq!(RouterLayout::of(&manager, &set), RouterLayout::Flat, "disabled");
        set[0].enabled = true;
        set[0].source_type = "splunk_hec".into();
        assert_eq!(RouterLayout::of(&manager, &set), RouterLayout::Flat, "a HEC parser reads its own lane");
        set[0].source_type = "http".into();
        set[0].activation_parked = true;
        super::super::fanin_slots::force_for_test(Some(true));
        let parked = RouterLayout::of(&manager, &set);
        super::super::fanin_slots::force_for_test(None);
        assert_eq!(parked, RouterLayout::Bucketed, "parked");
    }
}

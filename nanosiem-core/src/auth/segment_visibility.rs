// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a caller may learn from the header of a stored data block (segment).
//!
//! A segment holds events of several log sources. Its header describes all of them together: total
//! rows, first and last event time, field names. A caller who may not read one of those sources
//! must not see such a total as if it were theirs, so every schema or coverage answer goes through
//! [`visible_segment`]:
//!
//! * rows per source are shown for readable sources, when the header recorded them;
//! * everything that describes the whole segment is shown only if the caller may read all of it;
//! * otherwise the answer is marked `incomplete` instead of being filled in with an estimate.

use std::collections::{BTreeMap, BTreeSet};

/// The header fields that decide what is visible.
#[derive(Debug, Clone, Copy)]
pub struct SegmentHeader<'a> {
    pub row_count: u64,
    pub source_type_ids: &'a [u16],
    /// Rows per source; empty in headers written before this was recorded.
    pub source_type_counts: &'a BTreeMap<u16, u64>,
    /// The segment also holds rows of a tenant other than the caller's.
    pub shared_with_other_tenants: bool,
}

/// The part of a segment header one caller may see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleSegment {
    /// Readable sources with their row count, `None` when only a mixed total is known.
    pub sources: Vec<(u16, Option<u64>)>,
    /// Readable rows in the whole segment, `None` when only a mixed total is known.
    pub rows: Option<u64>,
    /// The caller may read every row, so time range and field names may be shown too.
    pub complete: bool,
}

/// The visible part of `header`, or `None` when the caller may read nothing in it.
///
/// `restricted` callers never see segments without source information: nobody can tell whether
/// those rows are theirs.
pub fn visible_segment(
    header: SegmentHeader<'_>,
    restricted: bool,
    allows: impl Fn(u16) -> bool,
) -> Option<VisibleSegment> {
    let ids: BTreeSet<u16> = header
        .source_type_ids
        .iter()
        .chain(header.source_type_counts.keys())
        .copied()
        .collect();
    let allowed: Vec<u16> = ids.iter().copied().filter(|&id| allows(id)).collect();
    let complete = allowed.len() == ids.len() && !header.shared_with_other_tenants;
    if allowed.is_empty() {
        if restricted || !ids.is_empty() || header.row_count == 0 {
            return None;
        }
        return Some(VisibleSegment {
            sources: Vec::new(),
            rows: complete.then_some(header.row_count),
            complete,
        });
    }
    let has_counts = !header.source_type_counts.is_empty() && !header.shared_with_other_tenants;
    let even_share = (header.row_count / allowed.len() as u64).max(1);
    let sources: Vec<(u16, Option<u64>)> = allowed
        .into_iter()
        .map(|id| {
            let rows = if has_counts {
                header.source_type_counts.get(&id).copied()
            } else {
                complete.then_some(even_share)
            };
            (id, rows)
        })
        .collect();
    let rows = if has_counts {
        sources.iter().map(|(_, rows)| *rows).sum()
    } else {
        complete.then_some(header.row_count)
    };
    Some(VisibleSegment {
        sources,
        rows,
        complete,
    })
}

/// Rows and time range added up over the visible parts of many segments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisibleCoverage {
    /// Rows the caller may read; a minimum when `incomplete`.
    pub rows: u64,
    pub segments: usize,
    pub min_ms: Option<i64>,
    pub max_ms: Option<i64>,
    /// Some readable rows sit in segments shared with data the caller may not read. Their time
    /// range, and possibly their number, is left out of the fields above.
    pub incomplete: bool,
}

impl VisibleCoverage {
    /// Add `segments` segments. `time_range` is `None` when it also covers hidden rows.
    pub fn add(&mut self, rows: Option<u64>, time_range: Option<(i64, i64)>, segments: usize) {
        self.rows = self.rows.saturating_add(rows.unwrap_or(0));
        self.segments = self.segments.saturating_add(segments);
        self.incomplete |= rows.is_none() || time_range.is_none();
        if let Some((min, max)) = time_range {
            self.min_ms = Some(self.min_ms.map_or(min, |m| m.min(min)));
            self.max_ms = Some(self.max_ms.map_or(max, |m| m.max(max)));
        }
    }

    /// Event count in words, for generated documents.
    pub fn events_text(rows: u64, incomplete: bool) -> String {
        match (rows, incomplete) {
            (0, true) => "event count not available".to_string(),
            (n, true) => format!("at least {n} events"),
            (n, false) => format!("{n} events"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_COUNTS: &BTreeMap<u16, u64> = &BTreeMap::new();

    fn header<'a>(ids: &'a [u16], counts: &'a BTreeMap<u16, u64>) -> SegmentHeader<'a> {
        SegmentHeader {
            row_count: 1_000,
            source_type_ids: ids,
            source_type_counts: counts,
            shared_with_other_tenants: false,
        }
    }

    #[test]
    fn mixed_segment_without_counts_never_shows_the_total() {
        let v = visible_segment(header(&[1, 2], NO_COUNTS), true, |id| id == 1).unwrap();
        assert_eq!(v.sources, vec![(1, None)]);
        assert_eq!((v.rows, v.complete), (None, false));
    }

    #[test]
    fn mixed_segment_with_counts_shows_only_the_readable_rows() {
        let counts = BTreeMap::from([(1, 40), (2, 960)]);
        let v = visible_segment(header(&[1, 2], &counts), true, |id| id == 1).unwrap();
        assert_eq!(v.sources, vec![(1, Some(40))]);
        assert_eq!((v.rows, v.complete), (Some(40), false));
    }

    #[test]
    fn fully_readable_segment_is_unchanged() {
        let v = visible_segment(header(&[1, 2], NO_COUNTS), false, |_| true).unwrap();
        assert_eq!(v.sources, vec![(1, Some(500)), (2, Some(500))]);
        assert_eq!((v.rows, v.complete), (Some(1_000), true));
    }

    #[test]
    fn denied_and_unattributed_segments_are_hidden() {
        assert_eq!(visible_segment(header(&[2], NO_COUNTS), true, |id| id == 1), None);
        assert_eq!(visible_segment(header(&[], NO_COUNTS), true, |_| true), None);
        let open = visible_segment(header(&[], NO_COUNTS), false, |_| true).unwrap();
        assert_eq!((open.rows, open.complete), (Some(1_000), true));
    }

    #[test]
    fn another_tenants_rows_in_the_segment_make_every_count_unknown() {
        let counts = BTreeMap::from([(1, 1_000)]);
        let mut h = header(&[1], &counts);
        h.shared_with_other_tenants = true;
        let v = visible_segment(h, false, |_| true).unwrap();
        assert_eq!((v.rows, v.complete), (None, false));
        assert_eq!(v.sources, vec![(1, None)]);
    }

    #[test]
    fn coverage_says_when_it_is_incomplete() {
        let mut c = VisibleCoverage::default();
        c.add(Some(10), Some((5, 9)), 1);
        assert!(!c.incomplete);
        c.add(None, None, 1);
        assert_eq!((c.rows, c.segments, c.min_ms, c.max_ms), (10, 2, Some(5), Some(9)));
        assert!(c.incomplete);
        assert_eq!(VisibleCoverage::events_text(10, true), "at least 10 events");
        assert_eq!(VisibleCoverage::events_text(0, true), "event count not available");
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cross-layer integration tests pairing `nanosiem-query` codegen/validation
//! with `nanosiem-core` (`detection::query_enrichment`, `search::classification`,
//! `search::service::validate_query_field_names`), preserved verbatim from
//! `nanosiem-core/src/query` during NAN-6170.

use chrono::{TimeZone, Utc};
use nanosiem_core::detection::query_enrichment::inject_timestamp_bounds;
use nanosiem_core::query::{parse_query, ClickHouseSqlGenerator, PrettyPrint, TimeRange};
use nanosiem_core::search::classification::OCSF_LANE_SQL;

fn time_range() -> TimeRange {
    TimeRange {
        start: Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap(),
        end: Utc.with_ymd_and_hms(2024, 1, 2, 0, 0, 0).unwrap(),
    }
}

#[test]
fn ocsf_alert_lane_stays_the_findings_category() {
    assert!(
        OCSF_LANE_SQL.contains("WHEN category_uid = 2 THEN 4"),
        "ALERT lane must stay the Findings category"
    );
}

#[test]
fn detection_enrichment_bounds_reach_sql_for_top_rare_timechart() {
    let gen = ClickHouseSqlGenerator::new();
    for q in [
        "* | top src_ip",
        "* | rare status by user",
        "* | timechart span=1h count by src_ip",
    ] {
        let enriched = inject_timestamp_bounds(&parse_query(q).unwrap());
        let printed = PrettyPrint::pretty_print(&enriched);
        let reparsed =
            parse_query(&printed).unwrap_or_else(|e| panic!("{q}: re-parse of `{printed}` failed: {e}"));
        let sql = gen.generate(&reparsed, &time_range()).unwrap();
        assert!(
            sql.contains("min(timestamp) AS _first_seen")
                && sql.contains("max(timestamp) AS _last_seen"),
            "{q}: enriched SQL must carry the canonical bounds, got:\n{sql}"
        );
    }
}

#[test]
fn enriched_top_after_timestamp_drop_generates_sql_without_bounds() {
    let gen = ClickHouseSqlGenerator::new();
    let enriched =
        inject_timestamp_bounds(&parse_query("* | fields src_ip | top src_ip").unwrap());
    let printed = PrettyPrint::pretty_print(&enriched);
    let sql = gen
        .generate(&parse_query(&printed).unwrap(), &time_range())
        .unwrap();
    assert!(
        !sql.contains("_first_seen"),
        "top after `fields src_ip` must stay bounds-free (D3), got:\n{sql}"
    );
}

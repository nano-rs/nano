// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure ClickHouse SQL visibility predicates for IOC lists and platform feed
//! bundles (`custom_enrichment_results` / `ip_enrichments`).
//!
//! Shared between nPL SQL codegen (`ioc_feed_indicator_subquery`) and
//! `nanosiem-core`'s enrichment/platform-feed readers so visibility rules stay
//! single-source-of-truth with zero DB-driver dependencies in `nanosiem-query`.

/// Reserved namespace stem of code-free IOC list rows (enterprise `ioc_lists`).
pub const IOC_LIST_NAMESPACE: &str = "ioc_list";

/// Bare name of the IOC list publication commit-marker table (migration 182).
pub const IOC_LIST_COMMITS_TABLE: &str = "ioc_list_commits";

/// Generation-key stem of every platform feed row (CH migration 184).
pub const PLATFORM_FEED_NAMESPACE: &str = "platform_feed";

/// Bare name of the platform feed commit-marker table (CH migration 184).
pub const PLATFORM_FEED_COMMITS_TABLE: &str = "platform_feed_commits";

/// Ownership marker column on `custom_enrichment_results` and `ip_enrichments`
/// (CH migration 184): 1 only on rows the platform feed loader wrote.
pub const PLATFORM_FEED_MARKER: &str = "platform_feed";

/// Bundle feeds whose rows go to `custom_enrichment_results` (the IOC feeds).
pub const IOC_BUNDLE_FEEDS: &[&str] = &["threatfox", "tor_exit_nodes"];

/// Generation key of `feed` in the install with `sequence`.
pub fn storage_key(feed: &str, sequence: u64) -> String {
    format!("{PLATFORM_FEED_NAMESPACE}/{feed}/{sequence}")
}

/// Storage namespace of one IOC list publication.
pub fn ioc_list_namespace(version: u32) -> String {
    format!("{IOC_LIST_NAMESPACE}/{version}")
}

/// SQL predicate: the row is NOT an IOC list row.
pub fn not_ioc_list_row() -> String {
    format!("NOT startsWith(namespace, '{IOC_LIST_NAMESPACE}/')")
}

/// SQL predicate over `key_column` (`namespace` of `custom_enrichment_results`,
/// `source_id` of `ip_enrichments`): the row is not a platform feed row
/// (marker 0), or it belongs to its feed's active (latest committed) generation.
pub fn visible_predicate(key_column: &str, commits_table: &str) -> String {
    format!(
        "({PLATFORM_FEED_MARKER} = 0 OR {key_column} GLOBAL IN \
         (SELECT argMax(storage_key, (sequence, committed_at)) FROM {commits_table} GROUP BY feed_id))"
    )
}

/// NAN-4959 (IOC parity): row-level visibility predicate for
/// `custom_enrichment_results`, matching CH migration 187's IOC dictionary
/// refresh.
pub fn ioc_visible_predicate(commits_table: &str) -> String {
    let feeds = IOC_BUNDLE_FEEDS
        .iter()
        .map(|f| format!("'{f}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "(({PLATFORM_FEED_MARKER} = 0 AND (is_marketplace = 0 OR 'ioc' GLOBAL NOT IN \
         (SELECT 'ioc' FROM {commits_table} WHERE feed_id IN ({feeds}) AND storage_key != ''))) \
         OR ({PLATFORM_FEED_MARKER} = 1 AND namespace GLOBAL IN \
         (SELECT argMax(storage_key, (sequence, committed_at)) FROM {commits_table} GROUP BY feed_id)))"
    )
}

/// Row-level visibility predicate for `custom_enrichment_results`
/// (NAN-4902 lane G, NAN-4948, NAN-4959).
pub fn committed_rows_predicate(commits_table: &str) -> String {
    let platform_commits = commits_table.replace(
        IOC_LIST_COMMITS_TABLE,
        PLATFORM_FEED_COMMITS_TABLE,
    );
    format!(
        "(({} OR version GLOBAL IN (SELECT max(version) FROM {commits_table} GROUP BY list_id)) AND {})",
        not_ioc_list_row(),
        ioc_visible_predicate(&platform_commits)
    )
}

/// The commits table matching a fully-qualified `custom_enrichment_results`
/// reference (local or `_distributed`), for callers that only hold the table
/// string.
pub fn commits_table_for(results_table: &str) -> String {
    results_table.replace("custom_enrichment_results", IOC_LIST_COMMITS_TABLE)
}

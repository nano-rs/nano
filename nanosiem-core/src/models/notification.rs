// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notification model for in-app notifications

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::typeid;

macro_rules! define_notification_types {
    (
        $(
            $(#[$meta:meta])*
            $variant:ident => $wire:literal,
        )+
    ) => {
        /// Notification type
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
        )]
        #[sqlx(type_name = "text", rename_all = "snake_case")]
        #[serde(rename_all = "snake_case")]
        pub enum NotificationType {
            $(
                $(#[$meta])*
                $variant,
            )+
        }

        impl NotificationType {
            /// Every core `NotificationType` variant, generated from the single
            /// enum definition so no variant can ever be omitted (`NAN-6482`).
            pub const ALL: &'static [Self] = &[
                $(Self::$variant,)+
            ];
        }

        impl std::fmt::Display for NotificationType {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let wire = match self {
                    $(Self::$variant => $wire,)+
                };
                f.write_str(wire)
            }
        }
    };
}

define_notification_types! {
    CaseMention => "case_mention",
    CaseAssigned => "case_assigned",
    CaseStatusChange => "case_status_change",
    AlertAssigned => "alert_assigned",
    SearchAccessRemoved => "search_access_removed",
    CaseAccessRemoved => "case_access_removed",
    CaseShared => "case_shared",
    AiProviderDown => "ai_provider_down",
    DataFeedStale => "data_feed_stale",
    System => "system",
    TuningTriggered => "tuning_triggered",
    TuningValidationComplete => "tuning_validation_complete",
    TuningStagingDeployed => "tuning_staging_deployed",
    TuningPromoted => "tuning_promoted",
    TuningReverted => "tuning_reverted",
    SearchCompleted => "search_completed",
    SearchFailed => "search_failed",
    NotebookMention => "notebook_mention",
    DiskPressureWarning => "disk_pressure_warning",
    DiskPressurePartitionDropped => "disk_pressure_partition_dropped",
    ModelDeprecated => "model_deprecated",
    CaseEscalated => "case_escalated",
    /// A scheduled report finished and its artifacts are ready to download.
    ReportReady => "report_ready",
    /// A cancelled ClickHouse query is still running and holding a CPU core.
    StuckQueryDetected => "stuck_query_detected",
    /// A continuous baseline anomaly episode escalated for analyst triage.
    BaselineEpisodeEscalated => "baseline_episode_escalated",
}

/// A notification for a user
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Notification {
    #[serde(with = "typeid::notification")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub user_id: Uuid,
    pub notification_type: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[sqlx(default)]
    pub metadata: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Input for creating a new notification
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewNotification {
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub user_id: Uuid,
    pub notification_type: NotificationType,
    pub title: String,
    pub message: Option<String>,
    pub link: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Response for unread notification count
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UnreadCountResponse {
    pub count: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Strip `--` line comments and `/* ... */` block comments while preserving
    /// single-quoted SQL string literals (mirroring `db::migrations::strip_sql_comments`),
    /// so comment prose mentioning `notifications_type_check` or `pg_get_constraintdef`
    /// can never mislead the constraint scanner below.
    fn strip_sql_comments(sql: &str) -> String {
        let b = sql.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\'' => {
                    out.push(b'\'');
                    i += 1;
                    while i < b.len() {
                        out.push(b[i]);
                        if b[i] == b'\'' {
                            i += 1;
                            if b.get(i) == Some(&b'\'') {
                                out.push(b'\'');
                                i += 1;
                                continue;
                            }
                            break;
                        }
                        i += 1;
                    }
                }
                b'-' if b.get(i + 1) == Some(&b'-') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                    out.push(b'\n');
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                        i += 1;
                    }
                    i = (i + 2).min(b.len());
                    out.push(b' ');
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).expect("byte-exact copy of UTF-8 SQL stays UTF-8")
    }

    /// Apply one migration's effect on `public.notifications.notifications_type_check`
    /// to `admitted`, mirroring PostgreSQL DDL semantics:
    /// - A direct `CONSTRAINT notifications_type_check CHECK (... ARRAY[...])`
    ///   replaces the allowed literal set.
    /// - A union `DO` block reading `pg_get_constraintdef` preserves every
    ///   existing literal and unions in its `required_values` / `array_append`
    ///   literals.
    fn apply_notifications_type_check_sql(sql: &str, admitted: &mut BTreeSet<String>) -> bool {
        let sql = strip_sql_comments(sql);
        if !sql.contains("notifications_type_check") {
            return false;
        }
        let lit_re = regex::Regex::new(r"'([a-z][a-z0-9_]*)'").unwrap();

        if sql.contains("pg_get_constraintdef") {
            let mut added = BTreeSet::new();
            let req_re =
                regex::Regex::new(r"(?is)required_values\b[^;]*?ARRAY\s*\[(?P<body>[^\]]+)\]")
                    .unwrap();
            for cap in req_re.captures_iter(&sql) {
                for lit in lit_re.captures_iter(&cap["body"]) {
                    added.insert(lit[1].to_string());
                }
            }
            let append_re = regex::Regex::new(
                r"(?is)array_append\s*\([^,]+,\s*'([a-z][a-z0-9_]*)'\s*\)",
            )
            .unwrap();
            for cap in append_re.captures_iter(&sql) {
                added.insert(cap[1].to_string());
            }
            assert!(
                !added.is_empty(),
                "union migration referencing notifications_type_check exposed no added literals"
            );
            admitted.extend(added);
            return true;
        }

        let check_re = regex::Regex::new(
            r"(?is)CONSTRAINT\s+notifications_type_check\s+CHECK\s*\([^;]*?ARRAY\s*\[(?P<body>[^\]]+)\]",
        )
        .unwrap();
        let cap = check_re
            .captures(&sql)
            .expect("notifications_type_check DDL must define an ARRAY[...] literal set");
        let replaced: BTreeSet<String> = lit_re
            .captures_iter(&cap["body"])
            .map(|m| m[1].to_string())
            .collect();
        assert!(
            !replaced.is_empty(),
            "notifications_type_check replacement produced an empty literal set"
        );
        *admitted = replaced;
        true
    }

    #[test]
    fn baseline_episode_escalated_notification_type_round_trips_snake_case() {
        let kind = NotificationType::BaselineEpisodeEscalated;
        assert_eq!(kind.to_string(), "baseline_episode_escalated");
        let serialized = serde_json::to_string(&kind).expect("serialize notification type");
        assert_eq!(serialized, "\"baseline_episode_escalated\"");
        let parsed: NotificationType =
            serde_json::from_str(&serialized).expect("deserialize notification type");
        assert_eq!(parsed, NotificationType::BaselineEpisodeEscalated);
    }

    #[test]
    fn notification_type_all_is_unique_and_matches_serde_snake_case() {
        // `NotificationType`, `NotificationType::ALL`, and `Display` are all
        // generated by `define_notification_types!`, so no variant can be
        // omitted from `ALL`. Here we verify uniqueness and exact parity
        // between `Display` wire strings and serde `snake_case`.
        let mut seen = BTreeSet::new();
        for &variant in NotificationType::ALL {
            let display = variant.to_string();
            assert!(
                seen.insert(display.clone()),
                "duplicate NotificationType wire string in ALL: {display}"
            );
            let serialized = serde_json::to_string(&variant).expect("serialize NotificationType");
            assert_eq!(serialized, format!("\"{display}\""));
            let round_trip: NotificationType =
                serde_json::from_str(&serialized).expect("deserialize NotificationType");
            assert_eq!(round_trip, variant);
        }
        assert_eq!(seen.len(), NotificationType::ALL.len());
        assert!(!seen.is_empty());
    }

    #[test]
    fn notifications_type_check_scanner_ignores_comments() {
        let mut admitted = BTreeSet::from(["existing_type".to_string()]);
        let comment_only = "-- mentions notifications_type_check and pg_get_constraintdef\n\
             /* CONSTRAINT notifications_type_check CHECK (notification_type = ANY (ARRAY['bogus'])) */\n\
             SELECT 1;";
        assert!(!apply_notifications_type_check_sql(comment_only, &mut admitted));
        assert_eq!(admitted, BTreeSet::from(["existing_type".to_string()]));
    }

    /// NAN-6482: every `NotificationType` variant's `Display` string MUST be
    /// admitted by `public.notifications.notifications_type_check` on BOTH the
    /// legacy migration path and the fresh open-init path, and core widening
    /// migrations past enterprise overlay `9000074` MUST preserve existing
    /// literals (such as `'internal_domains_changed'`) via union.
    #[test]
    fn every_notification_type_is_admitted_by_latest_notifications_type_check_migration() {
        let migrator = sqlx::migrate!("../migrations/postgres");
        let mut ordered: Vec<_> = migrator.iter().collect();
        ordered.sort_by_key(|m| m.version);

        // 1. Legacy path: replay every core migration from 001..latest.
        let mut legacy_admitted = BTreeSet::new();
        for m in &ordered {
            apply_notifications_type_check_sql(m.sql.as_str(), &mut legacy_admitted);
        }

        // 2. Fresh open path: start from `000_open_init.sql` (<= baseline 175)
        //    and apply every core migration > OPEN_INIT_BASELINE_VERSION.
        let open_init = include_str!("../../../migrations/postgres-open/000_open_init.sql");
        let mut fresh_admitted = BTreeSet::new();
        assert!(
            apply_notifications_type_check_sql(open_init, &mut fresh_admitted),
            "000_open_init.sql must define notifications_type_check"
        );
        for m in ordered
            .iter()
            .filter(|m| m.version > crate::db::migrations::OPEN_INIT_BASELINE_VERSION)
        {
            apply_notifications_type_check_sql(m.sql.as_str(), &mut fresh_admitted);
        }

        // 3. Existing enterprise upgrade path: `9000074_internal_domain_suffixes.sql`
        //    already added `'internal_domains_changed'` on top of migration 241 before
        //    post-241 core migrations run. Ensure none of them drop it.
        let mut enterprise_upgrade_admitted = BTreeSet::new();
        for m in ordered.iter().filter(|m| m.version <= 241) {
            apply_notifications_type_check_sql(m.sql.as_str(), &mut enterprise_upgrade_admitted);
        }
        enterprise_upgrade_admitted.insert("internal_domains_changed".to_string());
        for m in ordered.iter().filter(|m| m.version > 241) {
            apply_notifications_type_check_sql(m.sql.as_str(), &mut enterprise_upgrade_admitted);
        }
        assert!(
            enterprise_upgrade_admitted.contains("internal_domains_changed"),
            "core migration past 241 narrowed notifications_type_check and dropped \
             enterprise literal 'internal_domains_changed'; use the pg_get_constraintdef \
             union pattern instead of a hardcoded DROP/ADD"
        );

        let expected: BTreeSet<String> = NotificationType::ALL
            .iter()
            .map(ToString::to_string)
            .collect();
        for (path_name, admitted) in [
            ("legacy", &legacy_admitted),
            ("fresh-open", &fresh_admitted),
            ("enterprise-upgrade", &enterprise_upgrade_admitted),
        ] {
            let missing: Vec<&String> = expected.difference(admitted).collect();
            assert!(
                missing.is_empty(),
                "NotificationType variants missing from notifications_type_check on {path_name} \
                 migration path: {missing:?}. Add an idempotent union migration under \
                 migrations/postgres/ widening notifications_type_check."
            );
        }
    }
}

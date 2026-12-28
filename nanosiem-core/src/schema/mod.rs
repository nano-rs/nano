// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pluggable schema abstraction (`SchemaProfile`), re-exported from `nanosiem-query`
//! alongside the ClickHouse boot-time table/hint validation probes that require
//! `clickhouse::Client`.

mod boot_validation;
pub mod ocsf_validation;

pub use boot_validation::{validate_active_schema_table, SchemaValidationError};
pub use nanosiem_query::schema::*;
pub use ocsf_validation::{
    ocsf_class_grounding, ocsf_class_name, ocsf_validation_version, validate_ocsf_event,
    OcsfValidationDiagnostic, OcsfValidationResult,
};

/// Read the live `event` column type of `local_table` (`db.table`) once and
/// cache which manifest hints it carries. Returns how many are live. On any
/// error the cache is cleared, so the generator keeps the parity form.
pub async fn refresh_live_event_json_hints(
    client: &clickhouse::Client,
    local_table: &str,
) -> Result<usize, String> {
    let (db, table) = local_table
        .split_once('.')
        .unwrap_or(("nanosiem", local_table));
    let types = client
        .query("SELECT type FROM system.columns WHERE database = ? AND table = ? AND name = 'event'")
        .bind(db)
        .bind(table)
        .fetch_all::<String>()
        .await;
    match types {
        Ok(rows) => {
            let live = rows
                .first()
                .map(|t| event_json_hints_in_type(t))
                .unwrap_or_default();
            let n = live.len();
            set_live_event_json_hints(live);
            Ok(n)
        }
        Err(e) => {
            set_live_event_json_hints(Default::default());
            Err(e.to_string())
        }
    }
}

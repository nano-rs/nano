// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nano Pipe source helpers (NAN-4919): the identities a pipeline workspace
//! needs for one log source, and its preview samples from ClickHouse.

use super::{LogSourceService, LogSourceServiceError};
use crate::log_sources::types::LogSource;

/// Most samples one request may load.
pub const MAX_PIPE_SAMPLES: usize = 100;

/// The `source_type` a source's events carry in ClickHouse (and in the
/// caller's source scope): a routed source writes its safe name, every other
/// transport its declared type (mirrors `parser_config::generate_output_transform`).
pub fn pipe_route_key(source: &LogSource) -> String {
    if source.source_type == "routed" {
        nanosiem_core::vector_naming::safe_name(&source.name)
    } else {
        source.source_type.clone()
    }
}

/// Every route key (`metadata.log_source` / `source_type`) a log source claims:
/// all non-empty `match_values` aliases (trimmed, lowercased, deduped), or its
/// single fallback [`pipe_route_key`] when `match_values` is absent/empty.
pub fn pipe_route_keys(source: &LogSource) -> Vec<String> {
    let mut keys: Vec<String> = source
        .match_values
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|v| v.trim().to_lowercase())
        .filter(|v| !v.is_empty())
        .collect();
    if keys.is_empty() {
        let fallback = pipe_route_key(source).trim().to_lowercase();
        if !fallback.is_empty() {
            keys.push(fallback);
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// The Vector component whose INPUT is the source's pipeline input: the
/// `_parse` slot, or the extension when the source is extension-only.
pub fn pipe_tap_component(source: &LogSource) -> String {
    let safe = nanosiem_core::vector_naming::safe_name(&source.name);
    let stub = source.parser_vrl.trim().is_empty()
        && source.extension_enabled
        && source
            .extension_vrl
            .as_deref()
            .is_some_and(|ext| !ext.trim().is_empty());
    if stub {
        format!("{safe}_extension")
    } else {
        format!("{safe}_parse")
    }
}

impl LogSourceService {
    /// Recent stored events of `source` as preview inputs (`{"message": …}`),
    /// newest first, under the caller's source scope.
    pub async fn pipe_recent_events(
        &self,
        source: &LogSource,
        limit: usize,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<serde_json::Value>, LogSourceServiceError> {
        let keys = pipe_route_keys(source);
        let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let rows = self
            .fetch_recent_messages_for_keys(
                &key_refs,
                limit.clamp(1, MAX_PIPE_SAMPLES),
                scope,
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|message| serde_json::json!({ "message": message }))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn sample_source(source_type: &str, name: &str, match_values: Option<Vec<&str>>) -> LogSource {
        let now = Utc::now();
        LogSource {
            id: Uuid::now_v7(),
            name: name.to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: source_type.to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: String::new(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: match_values.map(|vs| vs.into_iter().map(String::from).collect()),
            validated: true,
            validation_error: None,
            deployed: true,
            deployed_at: Some(now),
            first_deployed_at: Some(now),
            enabled: true,
            auto_heal_enabled: true,
            lifecycle_status: "active".to_string(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
            pipeline_updated_at: Some(now),
        }
    }

    #[test]
    fn pipe_route_keys_uses_all_match_values_and_falls_back_when_empty() {
        let multi = sample_source("routed", "Okta", Some(vec![" Okta_Sys ", "okta", "OKTA"]));
        assert_eq!(pipe_route_keys(&multi), vec!["okta", "okta_sys"]);

        let routed_no_match = sample_source("routed", "My Firewall", None);
        assert_eq!(pipe_route_keys(&routed_no_match), vec!["my_firewall"]);

        let direct = sample_source("syslog", "Edge Syslog", Some(vec![]));
        assert_eq!(pipe_route_keys(&direct), vec!["syslog"]);
    }
}

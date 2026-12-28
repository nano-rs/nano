// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5321: saving a VRL draft must not undeploy a published source.

use super::{deployed_reset_flags, DeployedResetFlags};
use crate::log_sources::types::UpdateLogSource;

#[test]
fn save_vrl_is_a_draft_change_not_a_config_change() {
    let flags = deployed_reset_flags(&UpdateLogSource {
        parser_vrl: Some(".x = 1".into()),
        ..Default::default()
    });
    assert_eq!(
        flags,
        DeployedResetFlags { config_changed: false, draft_changed: true, output_fields_changed: false }
    );
}

#[test]
fn extension_and_output_fields_are_draft_changes() {
    let flags = deployed_reset_flags(&UpdateLogSource {
        extension_vrl: Some(String::new()),
        extension_enabled: Some(true),
        output_fields: Some(serde_json::json!(["a"])),
        ..Default::default()
    });
    assert!(!flags.config_changed);
    assert!(flags.draft_changed);
    assert!(flags.output_fields_changed);
}

#[test]
fn routing_sampling_and_normalize_still_undeploy() {
    for update in [
        UpdateLogSource { match_values: Some(vec!["a".into()]), ..Default::default() },
        UpdateLogSource { sampling_ratio: Some(0.5), ..Default::default() },
        UpdateLogSource { source_type: Some("x".into()), ..Default::default() },
        UpdateLogSource { normalize_vrl: Some(".y = 1".into()), ..Default::default() },
    ] {
        let flags = deployed_reset_flags(&update);
        assert!(flags.config_changed, "{update:?}");
        assert!(!flags.draft_changed, "{update:?}");
    }
}

#[test]
fn metadata_only_update_changes_nothing() {
    let flags = deployed_reset_flags(&UpdateLogSource { name: Some("n".into()), ..Default::default() });
    assert!(!flags.config_changed && !flags.draft_changed);
}

#[test]
fn toggling_auto_heal_enabled_does_not_reset_deployed() {
    for val in [true, false] {
        let flags = deployed_reset_flags(&UpdateLogSource {
            auto_heal_enabled: Some(val),
            ..Default::default()
        });
        assert!(!flags.config_changed, "auto_heal_enabled={val} must not reset deployed");
        assert!(!flags.draft_changed, "auto_heal_enabled={val} must not mark draft changed");
        assert!(!flags.output_fields_changed);
    }
}

#[test]
fn update_sql_never_mutates_deployed_at_or_first_deployed_at_and_returns_pipeline_updated_at() {
    let sql = super::super::crud::UPDATE_LOG_SOURCE_SQL;
    let (set_clause, tail) = sql.rsplit_once("WHERE ").expect("outer WHERE clause");
    assert!(
        !set_clause.contains("deployed_at ="),
        "generic update must NEVER rewrite deployed_at (active_parser_published_at / NAN-6222): {set_clause}"
    );
    assert!(
        !set_clause.contains("first_deployed_at ="),
        "generic update must never rewrite immutable first_deployed_at: {set_clause}"
    );
    assert!(
        tail.contains("pipeline_updated_at"),
        "RETURNING must project pipeline_updated_at: {tail}"
    );
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Playbooks & Threat Hunts Git Adapter (NAN-6442).
//!
//! Security invariants:
//! - Threat hunts (`hunts/`) FORBID `enabled: true` and `auto_promote: true`
//!   from Git **by construction**:
//!   1. Raw YAML frontmatter is checked BEFORE typed deserialization and any
//!      truthy `enabled` / `auto_promote` key causes the hunt file to be rejected.
//!   2. Under enterprise builds, hunts are validated through
//!      `nanosiem_hunts::spec::HuntSpecDraft::from_frontmatter` (which omits
//!      `enabled` and `auto_promote` by construction) and `hunt_specs.enabled`
//!      is NEVER set to `TRUE` by Git sync.
//! - Response playbooks (`playbooks/`) preserve DB ACLs (`playbook_permissions`)
//!   and approval/live status on update.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaybooksHuntsSyncStats {
    pub playbooks_applied: usize,
    pub hunts_applied: usize,
    pub skipped_enterprise_only: usize,
    pub rejected: usize,
    pub errors: Vec<String>,
}

/// Extract raw YAML frontmatter mapping from a Markdown file (`---\n...\n---`).
pub fn extract_raw_frontmatter_yaml(content: &str) -> Result<Option<serde_yaml::Mapping>, String> {
    let trimmed = content.trim_start_matches('\u{feff}');
    if !trimmed.starts_with("---") {
        return Ok(None);
    }
    let after = &trimmed[3..];
    let Some(nl) = after.find('\n') else {
        return Ok(None);
    };
    let rest = &after[nl + 1..];
    let mut offset = 0usize;
    let mut close_start = None;
    for line in rest.split_inclusive('\n') {
        let stripped = line.trim_end_matches('\n').trim_end_matches('\r');
        if stripped == "---" || stripped == "..." {
            close_start = Some(offset);
            break;
        }
        offset += line.len();
    }
    let Some(end) = close_start else {
        return Err("unterminated YAML frontmatter fence".to_string());
    };
    let yaml_str = &rest[..end];
    let value: serde_yaml::Value = nanosiem_core::yaml_budget::from_str(yaml_str)
        .map_err(|e| format!("invalid YAML frontmatter: {e}"))?;
    match value {
        serde_yaml::Value::Mapping(map) => Ok(Some(map)),
        serde_yaml::Value::Null => Ok(None),
        _ => Err("frontmatter must be a YAML mapping".to_string()),
    }
}

/// Enforce the hunt frontmatter invariant (NAN-2238 / NAN-6442) in BOTH Open and
/// Enterprise builds: a hunt file in Git MUST NEVER declare `enabled: true` or
/// `auto_promote: true`.
pub fn validate_hunt_frontmatter_safety(path: &str, content: &str) -> Result<(), String> {
    let map = extract_raw_frontmatter_yaml(content)
        .map_err(|e| format!("{path}: {e}"))?
        .ok_or_else(|| format!("{path}: hunt file is missing required YAML frontmatter"))?;

    for forbidden_key in ["enabled", "auto_promote"] {
        if let Some(val) = map.get(serde_yaml::Value::String(forbidden_key.to_string())) {
            let is_truthy = match val {
                serde_yaml::Value::Bool(b) => *b,
                serde_yaml::Value::String(s) => {
                    matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1")
                }
                serde_yaml::Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
                _ => true,
            };
            if is_truthy {
                return Err(format!(
                    "{path}: hunt frontmatter forbids '{forbidden_key}: true' from Git (hunts must be enabled explicitly in UI)"
                ));
            }
        }
    }

    // Require explicit `kind: hunt` in frontmatter.
    let kind = map
        .get(serde_yaml::Value::String("kind".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim);
    if kind != Some("hunt") {
        return Err(format!(
            "{path}: hunt file must declare 'kind: hunt' in frontmatter"
        ));
    }
    Ok(())
}

/// Apply customer Git playbooks (`playbooks/`) and hunts (`hunts/`).
#[cfg(feature = "enterprise")]
pub async fn apply_git_playbooks_and_hunts(
    pool: &PgPool,
    playbook_files: &[(String, String)],
    hunt_files: &[(String, String)],
) -> PlaybooksHuntsSyncStats {
    use nanosiem_core::playbooks::{
        frontmatter::split_frontmatter,
        models::{PlaybookCategory, PlaybookKind},
        parser::parse_playbook,
    };
    use nanosiem_hunts::spec::HuntSpecDraft;

    let mut stats = PlaybooksHuntsSyncStats::default();

    for (path, content) in playbook_files {
        let (fm, body) = match split_frontmatter(content) {
            Ok(parsed) => parsed,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: invalid playbook frontmatter: {e}"));
                continue;
            }
        };
        if let Some(ref fm) = fm {
            if fm.kind == PlaybookKind::Hunt {
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{path}: hunt document placed under playbooks/; move to hunts/"
                ));
                continue;
            }
        }
        let tree = parse_playbook(body);
        let title = fm
            .as_ref()
            .and_then(|f| f.title.clone())
            .filter(|t| !t.trim().is_empty())
            .or_else(|| (!tree.title.trim().is_empty()).then(|| tree.title.clone()))
            .unwrap_or_else(|| path.clone());
        let category = fm
            .as_ref()
            .and_then(|f| f.category.as_deref())
            .and_then(PlaybookCategory::parse)
            .unwrap_or(PlaybookCategory::Identity);
        let subtitle = fm.as_ref().and_then(|f| f.subtitle.clone());
        let match_signals = fm
            .as_ref()
            .map(|f| f.match_signals.clone())
            .unwrap_or_default();
        let danger_policy = fm
            .as_ref()
            .and_then(|f| serde_json::to_value(&f.danger_policy).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let parsed_steps = serde_json::to_value(&tree).unwrap_or_else(|_| serde_json::json!({}));

        // Upsert by `source_playbook_path` STRICTLY excluding first-party signed
        // repository playbooks (`source_repository_id IS NULL`) while preserving
        // DB ACLs (`playbook_permissions`), preserving `danger_policy` on `live`
        // playbooks, and recording an immutable `playbook_versions` snapshot
        // inside the same transaction!
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: playbook tx begin failed: {e}"));
                continue;
            }
        };

        let existing: Option<(uuid::Uuid, String, i32, serde_json::Value)> = match sqlx::query_as(
            "SELECT id, status, current_version, danger_policy \
             FROM playbooks \
             WHERE source_playbook_path = $1 \
               AND kind = 'response' \
               AND source_repository_id IS NULL \
             FOR UPDATE \
             LIMIT 1",
        )
        .bind(path)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: playbook lookup failed: {e}"));
                continue;
            }
        };

        let upsert_res: Result<(uuid::Uuid, i32, serde_json::Value), sqlx::Error> = match existing {
            Some((id, existing_status, current_version, existing_danger_policy)) => {
                let next_version = current_version + 1;
                // On updates to already-`live` response playbooks, preserve the
                // operator-approved `danger_policy` so unattended Git pulls cannot
                // silently relax approval gates on live playbooks.
                let effective_danger_policy = if existing_status == "live" {
                    existing_danger_policy
                } else {
                    danger_policy.clone()
                };
                sqlx::query(
                    "UPDATE playbooks SET \
                        title = $2, \
                        subtitle = $3, \
                        category = $4, \
                        doc = $5, \
                        parsed_steps = $6, \
                        match_signals = $7, \
                        danger_policy = $8, \
                        current_version = $9, \
                        updated_at = NOW() \
                     WHERE id = $1 AND source_repository_id IS NULL",
                )
                .bind(id)
                .bind(&title)
                .bind(&subtitle)
                .bind(category.as_str())
                .bind(content)
                .bind(&parsed_steps)
                .bind(&match_signals)
                .bind(&effective_danger_policy)
                .bind(next_version)
                .execute(&mut *tx)
                .await
                .map(|_| (id, next_version, effective_danger_policy))
            }
            None => sqlx::query_scalar(
                "INSERT INTO playbooks \
                    (title, subtitle, category, doc, parsed_steps, match_signals, danger_policy, \
                     status, source_playbook_path, source_linked, kind) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'draft', $8, TRUE, 'response') \
                 RETURNING id",
            )
            .bind(&title)
            .bind(&subtitle)
            .bind(category.as_str())
            .bind(content)
            .bind(&parsed_steps)
            .bind(&match_signals)
            .bind(&danger_policy)
            .bind(path)
            .fetch_one(&mut *tx)
            .await
            .map(|id| (id, 1, danger_policy.clone())),
        };

        let (pb_id, version_num, effective_danger_policy) = match upsert_res {
            Ok(v) => v,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: playbook upsert failed: {e}"));
                continue;
            }
        };

        let version_metadata = serde_json::json!({
            "title": title,
            "subtitle": subtitle,
            "category": category.as_str(),
            "match_signals": match_signals,
            "danger_policy": effective_danger_policy,
            "source_playbook_path": path,
        });
        let ver_res = sqlx::query(
            "INSERT INTO playbook_versions \
                (playbook_id, version, doc, metadata, note, author_id, author_name) \
             VALUES ($1, $2, $3, $4, $5, NULL, 'git_sync') \
             ON CONFLICT (playbook_id, version) DO NOTHING",
        )
        .bind(pb_id)
        .bind(version_num)
        .bind(content)
        .bind(&version_metadata)
        .bind(format!("Synced from Git ({path})"))
        .execute(&mut *tx)
        .await;

        match ver_res {
            Ok(_) => match tx.commit().await {
                Ok(()) => stats.playbooks_applied += 1,
                Err(e) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{path}: playbook commit failed: {e}"));
                }
            },
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: playbook_versions insert failed: {e}"));
            }
        }
    }

    for (path, content) in hunt_files {
        if let Err(err) = validate_hunt_frontmatter_safety(path, content) {
            stats.rejected += 1;
            stats.errors.push(err);
            continue;
        }
        let (fm, body) = match split_frontmatter(content) {
            Ok(parsed) => parsed,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: invalid hunt frontmatter: {e}"));
                continue;
            }
        };
        let tree = parse_playbook(body);
        let draft = match HuntSpecDraft::from_frontmatter(fm.as_ref(), &tree) {
            Ok(d) => d,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: invalid hunt spec: {e}"));
                continue;
            }
        };

        let title = fm
            .as_ref()
            .and_then(|f| f.title.clone())
            .filter(|t| !t.trim().is_empty())
            .or_else(|| (!tree.title.trim().is_empty()).then(|| tree.title.clone()))
            .unwrap_or_else(|| path.clone());
        let category = fm
            .as_ref()
            .and_then(|f| f.category.as_deref())
            .and_then(PlaybookCategory::parse)
            .unwrap_or(PlaybookCategory::Endpoint);
        let parsed_steps = serde_json::to_value(&tree).unwrap_or_else(|_| serde_json::json!({}));

        // Resolve runner kind BEFORE opening the transaction (NAN-5546 /
        // NAN-6448 pool-safe) and derive the default `agent_detections_enabled`
        // flag for newly inserted hunts (NAN-6469: TRUE for server/any, FALSE
        // for desktop). Neither column is touched on `ON CONFLICT DO UPDATE` so
        // an analyst's manual choice (e.g. turning agent detections OFF) is
        // preserved across syncs.
        let runner_kind = nanosiem_hunts::runner_default::resolve(None)
            .await
            .unwrap_or_else(|_| "desktop".to_string());
        let agent_detections_enabled =
            nanosiem_hunts::agent_detections::default_hunt_agent_detections_enabled(
                &runner_kind,
                None,
            );

        // Atomically upsert playbook(kind='hunt') + hunt_specs in ONE transaction
        // (NAN-6448 pool-safe: only `&mut *tx` used inside transaction).
        // `hunt_specs.enabled` is NEVER set to TRUE here — stays FALSE on insert
        // and untouched on update.
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: tx begin failed: {e}"));
                continue;
            }
        };

        let existing_id: Option<uuid::Uuid> = match sqlx::query_scalar(
            "SELECT id FROM playbooks \
             WHERE source_playbook_path = $1 \
               AND kind = 'hunt' \
               AND source_repository_id IS NULL \
             FOR UPDATE \
             LIMIT 1",
        )
        .bind(path)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(id) => id,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: hunt lookup failed: {e}"));
                continue;
            }
        };

        let pb_res: Result<uuid::Uuid, sqlx::Error> = match existing_id {
            Some(id) => sqlx::query(
                "UPDATE playbooks SET \
                    title = $2, category = $3, doc = $4, parsed_steps = $5, \
                    current_version = current_version + 1, updated_at = NOW() \
                 WHERE id = $1 AND source_repository_id IS NULL",
            )
            .bind(id)
            .bind(&title)
            .bind(category.as_str())
            .bind(content)
            .bind(&parsed_steps)
            .execute(&mut *tx)
            .await
            .map(|_| id),
            None => sqlx::query_scalar(
                "INSERT INTO playbooks \
                    (title, category, doc, parsed_steps, status, source_playbook_path, source_linked, kind) \
                 VALUES ($1, $2, $3, $4, 'draft', $5, TRUE, 'hunt') \
                 RETURNING id",
            )
            .bind(&title)
            .bind(category.as_str())
            .bind(content)
            .bind(&parsed_steps)
            .bind(path)
            .fetch_one(&mut *tx)
            .await,
        };

        let playbook_id = match pb_res {
            Ok(id) => id,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: hunt playbook upsert failed: {e}"));
                continue;
            }
        };

        // `enabled` is deliberately omitted from INSERT (defaults FALSE) and
        // omitted from DO UPDATE (never elevated by Git pull).
        // `runner_kind` and `agent_detections_enabled` are set on INSERT only
        // and omitted from DO UPDATE so analyst opt-out is never overwritten.
        let spec_res = sqlx::query(
            "INSERT INTO hunt_specs \
                (playbook_id, playbook_kind, sweep_query, schedule_cron, schedule_timezone, \
                 required_source_types, mitre_tactic, mitre_technique, \
                 budget_max_turns, budget_max_tool_calls, budget_max_rows, budget_max_wall_seconds, \
                 lookback_window, runner_kind, agent_detections_enabled) \
             VALUES ($1, 'hunt', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (playbook_id) DO UPDATE SET \
                sweep_query = EXCLUDED.sweep_query, \
                schedule_cron = EXCLUDED.schedule_cron, \
                schedule_timezone = EXCLUDED.schedule_timezone, \
                required_source_types = EXCLUDED.required_source_types, \
                mitre_tactic = EXCLUDED.mitre_tactic, \
                mitre_technique = EXCLUDED.mitre_technique, \
                budget_max_turns = EXCLUDED.budget_max_turns, \
                budget_max_tool_calls = EXCLUDED.budget_max_tool_calls, \
                budget_max_rows = EXCLUDED.budget_max_rows, \
                budget_max_wall_seconds = EXCLUDED.budget_max_wall_seconds, \
                lookback_window = EXCLUDED.lookback_window, \
                updated_at = NOW()",
        )
        .bind(playbook_id)
        .bind(&draft.sweep_query)
        .bind(&draft.schedule_cron)
        .bind(&draft.schedule_timezone)
        .bind(&draft.required_source_types)
        .bind(&draft.mitre_tactic)
        .bind(&draft.mitre_technique)
        .bind(draft.budget.max_turns as i32)
        .bind(draft.budget.max_tool_calls as i32)
        .bind(draft.budget.max_rows as i32)
        .bind(draft.budget.max_wall_seconds as i32)
        .bind(&draft.lookback_window)
        .bind(&runner_kind)
        .bind(agent_detections_enabled)
        .execute(&mut *tx)
        .await;

        match spec_res {
            Ok(_) => match tx.commit().await {
                Ok(()) => stats.hunts_applied += 1,
                Err(e) => {
                    stats.rejected += 1;
                    stats.errors.push(format!("{path}: hunt commit failed: {e}"));
                }
            },
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: hunt_specs upsert failed: {e}"));
            }
        }
    }

    stats
}

/// Open-core build: validates hunt frontmatter safety invariant and records
/// enterprise-only skip counts without touching enterprise-only tables.
#[cfg(not(feature = "enterprise"))]
pub async fn apply_git_playbooks_and_hunts(
    _pool: &PgPool,
    playbook_files: &[(String, String)],
    hunt_files: &[(String, String)],
) -> PlaybooksHuntsSyncStats {
    let mut stats = PlaybooksHuntsSyncStats::default();
    stats.skipped_enterprise_only += playbook_files.len();
    for (path, content) in hunt_files {
        if let Err(err) = validate_hunt_frontmatter_safety(path, content) {
            stats.rejected += 1;
            stats.errors.push(err);
        } else {
            stats.skipped_enterprise_only += 1;
        }
    }
    stats
}

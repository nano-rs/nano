// SPDX-License-Identifier: AGPL-3.0-or-later

//! SOAR Flows & Custom Action Packs Git Adapter (NAN-6442).
//!
//! Security invariants:
//! - Custom Action Packs (`soar/packs/`) validate via `ActionPack::from_yaml`
//!   (<= 2 MiB, strict `SourceKind::CustomerAuthored`) AND run static
//!   `inspect_pack_egress_hosts` against `soar_egress_allowlist`. Any pack
//!   introducing unallowlisted `egress_hosts` is flagged as requiring admin
//!   review (`SafetyBoundaryKind::NewSoarEgressHosts`) and NOT auto-enabled!
//! - SOAR Flows (`soar/flows/`) validate via `FlowDocument::from_yaml` +
//!   7-field UTC cron spacing (`parse_schedule`). Git pull NEVER elevates
//!   `RequestAuthority` and NEVER auto-promotes flows to `live`.

use nanosiem_core::git_integration::GitIntegration;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
#[cfg(feature = "enterprise")]
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SoarSyncStats {
    pub packs_applied: usize,
    pub packs_requiring_egress_review: usize,
    pub flows_validated: usize,
    pub skipped_enterprise_only: usize,
    pub rejected: usize,
    pub errors: Vec<String>,
    pub egress_review_paths: Vec<String>,
}

/// Apply customer Git SOAR custom packs (`soar/packs/`) and validate flows (`soar/flows/`).
#[cfg(feature = "enterprise")]
pub async fn apply_git_soar_artifacts(
    pool: &PgPool,
    integration: &GitIntegration,
    pack_files: &[(String, String)],
    flow_files: &[(String, String)],
) -> SoarSyncStats {
    use nanosiem_enterprise::soar::{
        action::{ActionPack, SpecError},
        custom_packs::{
            bump_patch_version, check_serialized_definition_size, check_upsert_catalog_collision,
            inspect_pack_egress_hosts, parse_customer_authored_pack, security_surface_changes,
            MAX_CUSTOM_PACKS, MAX_CUSTOM_PACK_YAML_BYTES,
        },
        egress::EgressAllowEntry,
    };

    let mut stats = SoarSyncStats::default();
    let actor_id = integration
        .created_by
        .filter(|id| !id.is_nil())
        .unwrap_or_else(Uuid::now_v7);

    // Load current SOAR egress allowlist entries for static host review check (fail closed on DB error).
    let allowlist_rows: Vec<(String, i32, Vec<String>, Option<String>)> = match sqlx::query_as(
        "SELECT host, port, cidrs, ca_pem FROM soar_egress_allowlist",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            if !pack_files.is_empty() {
                stats.rejected += pack_files.len();
                stats.errors.push(format!(
                    "soar/packs: failed to load soar_egress_allowlist: {e}"
                ));
            }
            Vec::new()
        }
    };
    let allowlist_entries: Vec<EgressAllowEntry> = allowlist_rows
        .into_iter()
        .filter_map(|(host, port, cidrs, ca_pem)| {
            Some(EgressAllowEntry {
                host,
                port: u16::try_from(port).ok()?,
                cidrs,
                ca_pem,
            })
        })
        .collect();

    for (path, content) in pack_files {
        if !stats.errors.is_empty()
            && stats
                .errors
                .iter()
                .any(|e| e.starts_with("soar/packs: failed to load soar_egress_allowlist"))
        {
            break;
        }
        if content.len() > MAX_CUSTOM_PACK_YAML_BYTES {
            stats.rejected += 1;
            stats
                .errors
                .push(format!("{path}: custom pack YAML exceeds 2 MiB"));
            continue;
        }
        // Strict customer-authored pack validation (enforces source.kind = customer_authored
        // AND validate_customer_authored_actions blocking mutating read/agent_callable actions!).
        let pack = match parse_customer_authored_pack(content) {
            Ok(p) => p,
            Err(diags) => {
                let msg = diags
                    .into_iter()
                    .map(|d| d.message)
                    .collect::<Vec<_>>()
                    .join("; ");
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: custom pack validation failed: {msg}"));
                continue;
            }
        };

        let definition = match serde_json::to_value(&pack) {
            Ok(v) => v,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: serialize pack failed: {e}"));
                continue;
            }
        };
        if let Err(e) = check_serialized_definition_size(&definition) {
            stats.rejected += 1;
            stats
                .errors
                .push(format!("{path}: custom pack definition size check failed: {e}"));
            continue;
        }

        // Static egress-host review gate: any new unallowlisted egress host requires admin review!
        let egress_checks = inspect_pack_egress_hosts(&pack, &allowlist_entries, None);
        let unallowlisted: Vec<String> = egress_checks
            .iter()
            .filter(|c| c.needs_allowlist && !c.already_allowlisted)
            .map(|c| format!("{}:{}", c.host, c.port))
            .collect();
        if !unallowlisted.is_empty() {
            stats.packs_requiring_egress_review += 1;
            stats.egress_review_paths.push(format!(
                "{path}: requires admin egress_hosts review ({})",
                unallowlisted.join(", ")
            ));
            continue;
        }

        // All DB catalog-collision, cap, connection-binding, and security-surface checks
        // run INSIDE ONE transaction with FOR UPDATE locks (eliminating TOCTOU!).
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: tx begin failed: {e}"));
                continue;
            }
        };

        let existing_origin: Option<String> = match sqlx::query_scalar(
            "SELECT origin FROM soar_packs WHERE pack_name = $1 FOR UPDATE",
        )
        .bind(&pack.name)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(o) => o,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: soar_packs lock failed: {e}"));
                continue;
            }
        };

        let catalog_release_exists: bool = if existing_origin.is_none() {
            match sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM soar_catalog_releases WHERE pack_name = $1)",
            )
            .bind(&pack.name)
            .fetch_one(&mut *tx)
            .await
            {
                Ok(exists) => exists,
                Err(e) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{path}: soar_catalog_releases check failed: {e}"));
                    continue;
                }
            }
        } else {
            false
        };

        if let Err(e) = check_upsert_catalog_collision(existing_origin.as_deref(), catalog_release_exists) {
            let _ = tx.rollback().await;
            stats.rejected += 1;
            stats.errors.push(format!("{path}: {e}"));
            continue;
        }

        let existing_custom: Option<(String, bool, String, serde_json::Value)> =
            match sqlx::query_as(
                "SELECT version, enabled, yaml_source, definition \
                 FROM soar_custom_packs WHERE pack_name = $1 FOR UPDATE",
            )
            .bind(&pack.name)
            .fetch_optional(&mut *tx)
            .await
            {
                Ok(row) => row,
                Err(e) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{path}: soar_custom_packs lock failed: {e}"));
                    continue;
                }
            };

        if existing_custom.is_none() {
            let total_custom: i64 =
                match sqlx::query_scalar("SELECT count(*) FROM soar_custom_packs")
                    .fetch_one(&mut *tx)
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        stats.rejected += 1;
                        stats
                            .errors
                            .push(format!("{path}: custom pack count check failed: {e}"));
                        continue;
                    }
                };
            if total_custom >= MAX_CUSTOM_PACKS {
                let _ = tx.rollback().await;
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{path}: custom pack limit ({MAX_CUSTOM_PACKS}) reached"
                ));
                continue;
            }
        }

        // Lock any bound connections inside the transaction and withhold unattended
        // Git overwrite when active connections exist (preserves interactive
        // credentials:use re-proof).
        let bound_connection_ids: Vec<Uuid> = match sqlx::query_scalar(
            "SELECT id FROM soar_connections WHERE pack_name = $1 FOR UPDATE",
        )
        .bind(&pack.name)
        .fetch_all(&mut *tx)
        .await
        {
            Ok(ids) => ids,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: soar_connections lock failed: {e}"));
                continue;
            }
        };
        if !bound_connection_ids.is_empty() {
            let _ = tx.rollback().await;
            stats.packs_requiring_egress_review += 1;
            stats.egress_review_paths.push(format!(
                "{path}: custom pack '{}' has {} active connection(s); apply updates via SOAR Settings with interactive admin review",
                pack.name,
                bound_connection_ids.len()
            ));
            continue;
        }

        // On updates to existing packs, check the FULL credential/egress security
        // surface (`allow` including public/template hosts, `auth`, `credentials`,
        // `deployment_scope`, endpoint config, `test`). Any change is withheld for
        // interactive admin review!
        if let Some((_, _, ref old_yaml, ref old_def)) = existing_custom {
            let prev_pack = ActionPack::from_yaml(old_yaml)
                .or_else(|_| {
                    serde_json::from_value(old_def.clone())
                        .map_err(|e| SpecError::Invalid(e.to_string()))
                })
                .ok();
            let surface_changed: Vec<&'static str> = match prev_pack.as_ref() {
                Some(prev) => security_surface_changes(prev, &pack),
                None => vec!["previous_definition_unreadable"],
            };
            if !surface_changed.is_empty() {
                let _ = tx.rollback().await;
                stats.packs_requiring_egress_review += 1;
                stats.egress_review_paths.push(format!(
                    "{path}: custom pack '{}' modifies security surface ({}) and requires interactive admin review",
                    pack.name,
                    surface_changed.join(", ")
                ));
                continue;
            }
        }

        let next_version = existing_custom
            .as_ref()
            .map(|(ver, _, _, _)| bump_patch_version(ver))
            .unwrap_or_else(|| "1.0.0".to_string());
        let next_enabled = existing_custom
            .as_ref()
            .map(|(_, en, _, _)| *en)
            .unwrap_or(false);

        let r1 = sqlx::query(
            "INSERT INTO soar_custom_packs \
                 (pack_name, version, yaml_source, definition, enabled, created_by, updated_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $6) \
             ON CONFLICT (pack_name) DO UPDATE SET \
                 version = EXCLUDED.version, \
                 yaml_source = EXCLUDED.yaml_source, \
                 definition = EXCLUDED.definition, \
                 enabled = EXCLUDED.enabled, \
                 updated_by = EXCLUDED.updated_by, \
                 updated_at = NOW()",
        )
        .bind(&pack.name)
        .bind(&next_version)
        .bind(content)
        .bind(&definition)
        .bind(next_enabled)
        .bind(integration.created_by)
        .execute(&mut *tx)
        .await;

        let r2 = match r1 {
            Ok(_) => {
                sqlx::query(
                    "INSERT INTO soar_packs \
                         (pack_name, catalog_version, definition, enabled, installed_by, installed_at, \
                          pack_sha256, bundle_sha256, origin) \
                     VALUES ($1, $2, $3, $4, $5, NOW(), NULL, NULL, 'custom') \
                     ON CONFLICT (pack_name) DO UPDATE SET \
                         catalog_version = EXCLUDED.catalog_version, \
                         definition = EXCLUDED.definition, \
                         enabled = EXCLUDED.enabled, \
                         installed_by = EXCLUDED.installed_by, \
                         installed_at = NOW(), \
                         pack_sha256 = NULL, \
                         bundle_sha256 = NULL \
                     WHERE soar_packs.origin = 'custom'",
                )
                .bind(&pack.name)
                .bind(&next_version)
                .bind(&definition)
                .bind(next_enabled)
                .bind(actor_id)
                .execute(&mut *tx)
                .await
            }
            Err(e) => Err(e),
        };

        match r2 {
            Ok(done) if done.rows_affected() == 1 => match tx.commit().await {
                Ok(()) => stats.packs_applied += 1,
                Err(e) => {
                    stats.rejected += 1;
                    stats.errors.push(format!("{path}: pack commit failed: {e}"));
                }
            },
            Ok(_) => {
                let _ = tx.rollback().await;
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{path}: custom pack '{}' collides with non-custom pack in soar_packs",
                    pack.name
                ));
            }
            Err(e) => {
                let _ = tx.rollback().await;
                stats.rejected += 1;
                stats.errors.push(format!("{path}: pack upsert failed: {e}"));
            }
        }
    }

    for (path, content) in flow_files {
        match validate_soar_flow_yaml(path, content) {
            Ok(()) => {
                // Flows require a human `RequestAuthority` proof before going `live`
                // (`soar_flows.authority` is cryptographically bound to the saving admin).
                // Git pull validates syntax/DAG/cron and never fabricates or elevates
                // execution authority.
                stats.flows_validated += 1;
            }
            Err(err) => {
                stats.rejected += 1;
                stats.errors.push(err);
            }
        }
    }

    stats
}

/// Validate a SOAR OpenFlow YAML file (plus optional `trigger.cron` 7-field spacing).
#[cfg(feature = "enterprise")]
pub fn validate_soar_flow_yaml(path: &str, content: &str) -> Result<(), String> {
    use nanosiem_enterprise::soar::{flow::FlowDocument, flows::parse_schedule};

    let raw_val: serde_yaml::Value = nanosiem_core::yaml_budget::from_str(content)
        .map_err(|e| format!("{path}: invalid flow YAML: {e}"))?;

    // If wrapped in `{ flow: ..., trigger: ... }` validate both; otherwise parse directly as FlowDocument.
    if let Some(flow_node) = raw_val.get("flow") {
        let flow_yaml = serde_yaml::to_string(flow_node)
            .map_err(|e| format!("{path}: failed to extract flow node: {e}"))?;
        let doc = FlowDocument::from_yaml(&flow_yaml)
            .map_err(|e| format!("{path}: invalid FlowDocument: {e}"))?;
        if doc.value.modules.is_empty() {
            return Err(format!("{path}: flow must contain at least one module"));
        }
        if let Some(cron_expr) = raw_val
            .get("trigger")
            .and_then(|t| t.get("cron"))
            .and_then(serde_yaml::Value::as_str)
        {
            parse_schedule(cron_expr)
                .map_err(|e| format!("{path}: invalid flow schedule cron: {e}"))?;
        }
    } else {
        let doc = FlowDocument::from_yaml(content)
            .map_err(|e| format!("{path}: invalid FlowDocument: {e}"))?;
        if doc.value.modules.is_empty() {
            return Err(format!("{path}: flow must contain at least one module"));
        }
    }
    Ok(())
}

/// Open-core build: SOAR is enterprise-only; records skip counts without referencing
/// enterprise tables.
#[cfg(not(feature = "enterprise"))]
pub async fn apply_git_soar_artifacts(
    _pool: &PgPool,
    _integration: &GitIntegration,
    pack_files: &[(String, String)],
    flow_files: &[(String, String)],
) -> SoarSyncStats {
    SoarSyncStats {
        skipped_enterprise_only: pack_files.len() + flow_files.len(),
        ..Default::default()
    }
}

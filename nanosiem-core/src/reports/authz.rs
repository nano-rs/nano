// SPDX-License-Identifier: AGPL-3.0-or-later

//! Run-time authorization for scheduled reports (NAN-2065).
//!
//! Report definitions are durable, but their authorization is not: every
//! execution must re-resolve the owner's current account state, capabilities,
//! and (for dashboard reports) object ACL. This resolver deliberately bypasses
//! the request permission cache so a scheduler cannot keep executing after a
//! role or dashboard share is revoked.

use sqlparser::dialect::{ClickHouseDialect, DuckDbDialect};
use sqlparser::tokenizer::{Token, Tokenizer};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::permissions;
use crate::db::repository::DashboardRepositoryError;
use crate::query::{parse_query, Command, EvalExpression, Query, RiskScoreExpr, SearchExpr};
use crate::{Dashboard, DashboardRepository};

use super::service::SqlDialect;
use super::{ReportDefinition, ReportSourceType};

/// Maximum number of dashboard panels classified and executed for one report.
///
/// The authorization classifier and runner share this cap so an ignored panel
/// cannot demand (or avoid) a capability the production path never uses.
pub(super) const MAX_DASHBOARD_PANELS: usize = 50;

/// Authorization failure classification shared by the scheduler and API.
#[derive(Debug, Error)]
pub enum ReportAuthorizationError {
    /// The current authorization facts were resolved and do not allow access.
    #[error("{0}")]
    Denied(String),
    /// Authorization facts could not be resolved. Callers must fail closed.
    #[error("{0}")]
    Resolution(String),
}

/// Required capabilities for a report operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportAuthorizationIntent {
    Execute,
    Read,
}

/// Whether this exact stored panel would reach the report runner's raw-SQL arm.
///
/// Keep this predicate shared with `ReportService::run_panel`: capability
/// classification and execution must not drift into different interpretations
/// of malformed, empty, or unsupported metric widgets.
pub fn dashboard_panel_executes_search_sql(panel: &serde_json::Value) -> bool {
    let visualization_type = panel
        .get("visualizationType")
        .and_then(|value| value.as_str())
        .unwrap_or("table");
    let is_metric = visualization_type == "obs_metric"
        || panel
            .get("metricConfig")
            .is_some_and(|value| !value.is_null());
    if is_metric {
        return false;
    }
    let has_query = panel
        .get("query")
        .and_then(|value| value.as_str())
        .is_some_and(|query| !query.trim().is_empty());
    has_query && panel.get("queryMode").and_then(|value| value.as_str()) == Some("sql")
}

/// Whether any panel in a dashboard can execute through the raw-SQL path.
pub fn dashboard_executes_search_sql(dashboard: &Dashboard) -> bool {
    dashboard
        .panels
        .as_array()
        .is_some_and(|panels| {
            panels
                .iter()
                .take(MAX_DASHBOARD_PANELS)
                .any(dashboard_panel_executes_search_sql)
        })
}

fn eval_expr_uses_identity_enrichment(expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::FunctionCall { name, args } => {
            name.eq_ignore_ascii_case("resolve_identity")
                || args.iter().any(eval_expr_uses_identity_enrichment)
        }
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_uses_identity_enrichment(left) || eval_expr_uses_identity_enrichment(right)
        }
        EvalExpression::Field(_) | EvalExpression::Literal(_) => false,
    }
}

fn search_expr_uses_identity_enrichment(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_uses_identity_enrichment(l) || search_expr_uses_identity_enrichment(r)
        }
        SearchExpr::Not(i) | SearchExpr::Group(i) => search_expr_uses_identity_enrichment(i),
        SearchExpr::InSubsearch { subsearch, .. } => parsed_query_uses_identity_enrichment(subsearch),
        SearchExpr::FunctionFilter { function, .. }
        | SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => eval_expr_uses_identity_enrichment(function),
        _ => false,
    }
}

/// True if a parsed nPL pipeline uses `| resolve_identity` / `| resolve-identity`,
/// `| asset`, or `resolve_identity(...)` anywhere in its AST — including inside
/// `| join`, `| append`, `field IN [search ...]`, `| where`, `| eval`, aggregations,
/// `| transaction`, `| sequence`, `| funnel`, and `| risk` (R2-14).
pub fn parsed_query_uses_identity_enrichment(query: &Query) -> bool {
    match query {
        Query::Search(expr) => search_expr_uses_identity_enrichment(expr),
        Query::Piped { source, command } => {
            let cmd_uses = match command {
                Command::ResolveIdentity { .. } | Command::Asset { .. } => true,
                Command::Where { condition } => search_expr_uses_identity_enrichment(condition),
                Command::Eval { assignments } => assignments
                    .iter()
                    .any(|a| eval_expr_uses_identity_enrichment(&a.expression)),
                Command::Stats { aggregations, .. }
                | Command::EventStats { aggregations, .. }
                | Command::StreamStats { aggregations, .. }
                | Command::Chart { aggregations, .. }
                | Command::Timechart { aggregations, .. } => aggregations.iter().any(|a| {
                    a.field_expr
                        .as_ref()
                        .is_some_and(eval_expr_uses_identity_enrichment)
                        || a.condition
                            .as_ref()
                            .is_some_and(eval_expr_uses_identity_enrichment)
                }),
                Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                    parsed_query_uses_identity_enrichment(subsearch)
                }
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    startswith
                        .as_ref()
                        .is_some_and(search_expr_uses_identity_enrichment)
                        || endswith
                            .as_ref()
                            .is_some_and(search_expr_uses_identity_enrichment)
                }
                Command::Sequence { conditions, .. } => {
                    conditions.iter().any(search_expr_uses_identity_enrichment)
                }
                Command::Funnel { steps, .. } => steps
                    .iter()
                    .any(|(_, cond)| search_expr_uses_identity_enrichment(cond)),
                Command::Risk { score, factor, .. } => {
                    matches!(score, RiskScoreExpr::Dynamic(e) if eval_expr_uses_identity_enrichment(e))
                        || factor
                            .as_ref()
                            .is_some_and(eval_expr_uses_identity_enrichment)
                }
                _ => false,
            };
            cmd_uses || parsed_query_uses_identity_enrichment(source)
        }
    }
}

/// Whether an nPL query requires `enrichments:view` (R2-14).
///
/// Fails closed (`true`) when the query cannot be parsed so malformed or
/// unrecognized templates can never bypass the identity-enrichment gate.
pub fn npl_query_requires_enrichments_view(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok((npl, _)) = crate::search::query_processing::resolve_dataset_selector(trimmed, None)
    else {
        return true;
    };
    let Ok(parsed) = parse_query(&npl) else {
        return true;
    };
    parsed_query_uses_identity_enrichment(&parsed)
}

/// Whether a search report's stored `source_query` requires `enrichments:view` (R2-14).
///
/// Missing, blank, or unparseable queries fail closed (`true`).
pub fn report_search_query_requires_enrichments_view(source_query: Option<&str>) -> bool {
    match source_query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => npl_query_requires_enrichments_view(q),
        None => true,
    }
}

/// Whether a raw-SQL report panel references `entity_directory_leases` or
/// `entity_directory_sensors` and therefore requires `enrichments:view` (R2-14),
/// tokenized with the target engine's SQL dialect (`ClickHouseDialect` vs
/// `DuckDbDialect` for `nano/spool`).
///
/// Fails closed (`true`) on SQL tokenization errors.
pub fn sql_query_requires_enrichments_view_for_dialect(
    sql: &str,
    sql_dialect: SqlDialect,
) -> bool {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return false;
    }
    let now = chrono::Utc::now();
    let expanded = crate::sql_hygiene::expand_sql_time_macros_rfc3339(trimmed, &now, &now);
    let tokens = match sql_dialect {
        SqlDialect::DuckDb => {
            let dialect = DuckDbDialect {};
            Tokenizer::new(&dialect, &expanded).tokenize()
        }
        SqlDialect::ClickHouse => {
            let dialect = ClickHouseDialect {};
            Tokenizer::new(&dialect, &expanded).tokenize()
        }
    };
    let Ok(tokens) = tokens else {
        return true;
    };
    tokens.iter().any(|tok| match tok {
        Token::Word(w) => {
            w.value.eq_ignore_ascii_case("entity_directory_leases")
                || w.value.eq_ignore_ascii_case("entity_directory_sensors")
        }
        _ => false,
    })
}

/// Whether a raw-SQL report panel references `entity_directory_leases` or
/// `entity_directory_sensors` and therefore requires `enrichments:view` (R2-14).
///
/// Fails closed (`true`) on SQL tokenization errors.
pub fn sql_query_requires_enrichments_view(sql: &str) -> bool {
    sql_query_requires_enrichments_view_for_dialect(sql, SqlDialect::ClickHouse)
}

/// Whether this exact stored dashboard panel requires `enrichments:view` (R2-14),
/// after substituting declared dashboard variable defaults using `sql_dialect`
/// (NAN-6252, Fable R2 P2-1).
///
/// Shares metric/empty-query filtering with [`dashboard_panel_executes_search_sql`]
/// and `ReportService::run_panel`. Fails closed (`true`) if variable substitution
/// or query parsing fails.
pub fn dashboard_panel_requires_enrichments_view_with_variables_and_dialect(
    panel: &serde_json::Value,
    variables: &std::collections::HashMap<String, String>,
    sql_dialect: SqlDialect,
) -> bool {
    let visualization_type = panel
        .get("visualizationType")
        .and_then(|value| value.as_str())
        .unwrap_or("table");
    let is_metric = visualization_type == "obs_metric"
        || panel
            .get("metricConfig")
            .is_some_and(|value| !value.is_null());
    if is_metric {
        return false;
    }
    let Some(raw_query) = panel
        .get("query")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|q| !q.is_empty())
    else {
        return false;
    };
    let is_sql = dashboard_panel_executes_search_sql(panel);
    let query = if variables.is_empty() {
        raw_query.to_string()
    } else {
        match super::service::substitute_dashboard_variables(
            raw_query,
            variables,
            is_sql,
            sql_dialect,
            false,
        ) {
            Ok(substituted) => substituted,
            Err(_) => return true,
        }
    };
    if is_sql {
        sql_query_requires_enrichments_view_for_dialect(&query, sql_dialect)
    } else {
        npl_query_requires_enrichments_view(&query)
    }
}

/// Whether this exact stored dashboard panel requires `enrichments:view` (R2-14),
/// after substituting declared dashboard variable defaults (ClickHouse dialect).
pub fn dashboard_panel_requires_enrichments_view_with_variables(
    panel: &serde_json::Value,
    variables: &std::collections::HashMap<String, String>,
) -> bool {
    dashboard_panel_requires_enrichments_view_with_variables_and_dialect(
        panel,
        variables,
        SqlDialect::ClickHouse,
    )
}

/// Whether this exact stored dashboard panel requires `enrichments:view` (R2-14).
///
/// Shares metric/empty-query filtering with [`dashboard_panel_executes_search_sql`]
/// and `ReportService::run_panel`.
pub fn dashboard_panel_requires_enrichments_view(panel: &serde_json::Value) -> bool {
    let empty = std::collections::HashMap::new();
    dashboard_panel_requires_enrichments_view_with_variables(panel, &empty)
}

/// Whether any executable panel in a dashboard requires `enrichments:view` (R2-14),
/// using `sql_dialect` for SQL variable substitution and tokenization.
pub fn dashboard_requires_enrichments_view_for_dialect(
    dashboard: &Dashboard,
    sql_dialect: SqlDialect,
) -> bool {
    let variables = super::service::extract_dashboard_variable_defaults(&dashboard.layout);
    dashboard.panels.as_array().is_some_and(|panels| {
        panels.iter().take(MAX_DASHBOARD_PANELS).any(|panel| {
            dashboard_panel_requires_enrichments_view_with_variables_and_dialect(
                panel,
                &variables,
                sql_dialect,
            )
        })
    })
}

/// Whether any executable panel in a dashboard requires `enrichments:view` (R2-14).
///
/// Substitutes declared `dashboard.layout.variables` defaults before AST/SQL
/// parsing so dashboards using canonical unquoted `field=$var` filters parse
/// cleanly instead of tripping the fail-closed parser guard.
pub fn dashboard_requires_enrichments_view(dashboard: &Dashboard) -> bool {
    dashboard_requires_enrichments_view_for_dialect(dashboard, SqlDialect::ClickHouse)
}

/// Whether a report definition's template requires `enrichments:view` (R2-14).
pub fn report_definition_requires_enrichments_view(
    definition: &ReportDefinition,
    dashboard_requires_enrichments_view: bool,
) -> bool {
    match definition.source_type {
        ReportSourceType::Search => {
            report_search_query_requires_enrichments_view(definition.source_query.as_deref())
        }
        ReportSourceType::Dashboard => dashboard_requires_enrichments_view,
    }
}

/// Current dashboard object authorization facts used by request handlers and
/// execution authorization.
#[derive(Debug, Clone)]
pub struct ReportDashboardAuthorization {
    dashboard: Dashboard,
    requires_search_sql: bool,
    requires_enrichments_view: bool,
}

impl ReportDashboardAuthorization {
    pub fn dashboard(&self) -> &Dashboard {
        &self.dashboard
    }

    pub fn requires_search_sql(&self) -> bool {
        self.requires_search_sql
    }

    pub fn requires_enrichments_view(&self) -> bool {
        self.requires_enrichments_view
    }
}

/// Authorized source snapshot for one report execution.
///
/// Dashboard execution consumes this exact snapshot instead of reloading the
/// object after authorization, closing the ACL/query-mode check-to-use window.
#[derive(Debug, Clone)]
pub struct ReportExecutionAuthorization {
    dashboard: Option<ReportDashboardAuthorization>,
    /// NAN-5612: the owner lacks `detections:view`, so the run's scope
    /// refuses `dataset=signals` (re-resolved every run, like the rest).
    signals_denied: bool,
    /// R2-14: whether the authorized template (search query or dashboard snapshot)
    /// uses identity enrichment (`| resolve_identity`, `| asset`, `entity_directory_*`)
    /// or fails to parse (fail-closed).
    requires_enrichments_view: bool,
    /// R2-14: whether the owner currently holds `enrichments:view` (fail-closed default `false`).
    owner_allows_enrichment_views: bool,
}

impl ReportExecutionAuthorization {
    fn search(requires_enrichments_view: bool) -> Self {
        Self {
            dashboard: None,
            signals_denied: true,
            requires_enrichments_view,
            owner_allows_enrichment_views: false,
        }
    }

    fn dashboard(authorization: ReportDashboardAuthorization) -> Self {
        let requires_enrichments_view = authorization.requires_enrichments_view();
        Self {
            dashboard: Some(authorization),
            signals_denied: true,
            requires_enrichments_view,
            owner_allows_enrichment_views: false,
        }
    }

    fn with_owner_permissions(mut self, permissions: &[String]) -> Self {
        self.signals_denied = !permissions.iter().any(|p| p == permissions::DETECTIONS_VIEW);
        self.owner_allows_enrichment_views = permissions
            .iter()
            .any(|p| p == permissions::ENRICHMENTS_VIEW);
        self
    }

    /// NAN-5612: whether the run must refuse `dataset=signals`.
    pub fn signals_denied(&self) -> bool {
        self.signals_denied
    }

    pub fn dashboard_authorization(&self) -> Option<&ReportDashboardAuthorization> {
        self.dashboard.as_ref()
    }

    pub fn requires_search_sql(&self) -> bool {
        self.dashboard
            .as_ref()
            .is_some_and(ReportDashboardAuthorization::requires_search_sql)
    }

    /// R2-14: whether the authorized template requires `enrichments:view`.
    pub fn requires_enrichments_view(&self) -> bool {
        self.requires_enrichments_view
    }

    /// R2-14: whether the report owner currently holds `enrichments:view`.
    pub fn owner_allows_enrichment_views(&self) -> bool {
        self.owner_allows_enrichment_views
    }
}

/// Return all capabilities required for the source and operation.
///
/// This is shared with request handlers so JWT and API-key callers receive the
/// same source-aware gates as the scheduler's owner identity.
pub fn required_report_permissions(
    source_type: ReportSourceType,
    intent: ReportAuthorizationIntent,
) -> &'static [&'static str] {
    match (source_type, intent) {
        (ReportSourceType::Search, ReportAuthorizationIntent::Execute) => {
            &[permissions::SEARCH_EXECUTE]
        }
        (ReportSourceType::Dashboard, ReportAuthorizationIntent::Execute) => {
            &[permissions::SEARCH_EXECUTE, permissions::DASHBOARDS_VIEW]
        }
        (ReportSourceType::Search, ReportAuthorizationIntent::Read) => &[permissions::SEARCH_VIEW],
        (ReportSourceType::Dashboard, ReportAuthorizationIntent::Read) => {
            &[permissions::SEARCH_VIEW, permissions::DASHBOARDS_VIEW]
        }
    }
}

/// Authoritative, no-cache authorization resolver for durable report owners.
#[derive(Clone)]
pub struct ReportAuthorizer {
    pool: PgPool,
    sql_dialect: SqlDialect,
}

impl ReportAuthorizer {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            sql_dialect: SqlDialect::ClickHouse,
        }
    }

    /// Configure the SQL dialect used when substituting and tokenizing raw-SQL
    /// dashboard panels (`SqlDialect::DuckDb` on `nano/spool`, `ClickHouse` otherwise).
    pub fn with_sql_dialect(mut self, sql_dialect: SqlDialect) -> Self {
        self.sql_dialect = sql_dialect;
        self
    }

    /// Re-authorize a report immediately before execution.
    pub async fn authorize_execution(
        &self,
        definition: &ReportDefinition,
    ) -> Result<ReportExecutionAuthorization, ReportAuthorizationError> {
        self.ensure_owner_active(definition.owner_id).await?;
        let current_permissions = self.resolve_permissions(definition.owner_id).await?;
        for required in
            required_report_permissions(definition.source_type, ReportAuthorizationIntent::Execute)
        {
            if !current_permissions
                .iter()
                .any(|permission| permission == required)
            {
                return Err(ReportAuthorizationError::Denied(format!(
                    "report owner no longer has required permission {required}; run skipped"
                )));
            }
        }

        if definition.source_type == ReportSourceType::Search {
            let requires_enrichments_view =
                report_search_query_requires_enrichments_view(definition.source_query.as_deref());
            if requires_enrichments_view
                && !current_permissions
                    .iter()
                    .any(|permission| permission == permissions::ENRICHMENTS_VIEW)
            {
                return Err(ReportAuthorizationError::Denied(format!(
                    "report owner no longer has required permission {}; run skipped",
                    permissions::ENRICHMENTS_VIEW
                )));
            }
            return Ok(
                ReportExecutionAuthorization::search(requires_enrichments_view)
                    .with_owner_permissions(&current_permissions),
            );
        }

        let dashboard_id = definition.source_dashboard_id.ok_or_else(|| {
            ReportAuthorizationError::Denied(
                "dashboard report no longer identifies a dashboard; run skipped".to_string(),
            )
        })?;
        let dashboard_authorization = self
            .authorize_dashboard_access(definition.owner_id, dashboard_id)
            .await?;
        if dashboard_authorization.requires_search_sql()
            && !current_permissions
                .iter()
                .any(|permission| permission == permissions::SEARCH_SQL)
        {
            return Err(ReportAuthorizationError::Denied(format!(
                "report owner no longer has required permission {}; run skipped",
                permissions::SEARCH_SQL
            )));
        }
        if dashboard_authorization.requires_enrichments_view()
            && !current_permissions
                .iter()
                .any(|permission| permission == permissions::ENRICHMENTS_VIEW)
        {
            return Err(ReportAuthorizationError::Denied(format!(
                "report owner no longer has required permission {}; run skipped",
                permissions::ENRICHMENTS_VIEW
            )));
        }

        Ok(ReportExecutionAuthorization::dashboard(dashboard_authorization)
            .with_owner_permissions(&current_permissions))
    }

    /// Check current access to a dashboard object. There is intentionally no
    /// administrator bypass: report execution must obey the same object ACL as
    /// a direct dashboard read.
    pub async fn authorize_dashboard_access(
        &self,
        user_id: Uuid,
        dashboard_id: Uuid,
    ) -> Result<ReportDashboardAuthorization, ReportAuthorizationError> {
        let repository = DashboardRepository::new(self.pool.clone());
        let dashboard = match repository.find_by_id(dashboard_id).await {
            Ok(dashboard) => dashboard,
            Err(DashboardRepositoryError::NotFound(_)) => {
                return Err(ReportAuthorizationError::Denied(
                    "the report dashboard no longer exists or is unavailable".to_string(),
                ))
            }
            Err(error) => {
                return Err(ReportAuthorizationError::Resolution(format!(
                    "could not resolve report dashboard access ({error}); failing closed"
                )))
            }
        };
        let allowed = repository
            .check_user_access(&dashboard, user_id)
            .await
            .map_err(|error| {
                ReportAuthorizationError::Resolution(format!(
                    "could not resolve report dashboard access ({error}); failing closed"
                ))
            })?;
        if !allowed {
            return Err(ReportAuthorizationError::Denied(
                "report owner no longer has access to the dashboard; run skipped".to_string(),
            ));
        }
        let requires_search_sql = dashboard_executes_search_sql(&dashboard);
        let requires_enrichments_view =
            dashboard_requires_enrichments_view_for_dialect(&dashboard, self.sql_dialect);
        Ok(ReportDashboardAuthorization {
            dashboard,
            requires_search_sql,
            requires_enrichments_view,
        })
    }

    async fn ensure_owner_active(&self, owner_id: Uuid) -> Result<(), ReportAuthorizationError> {
        let status = sqlx::query_scalar::<_, String>("SELECT status FROM users WHERE id = $1")
            .bind(owner_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| {
                ReportAuthorizationError::Resolution(format!(
                    "could not resolve the report owner's status ({error}); failing closed"
                ))
            })?;
        match status.as_deref() {
            Some("active") => Ok(()),
            _ => Err(ReportAuthorizationError::Denied(
                "report owner disabled; run skipped".to_string(),
            )),
        }
    }

    async fn resolve_permissions(
        &self,
        owner_id: Uuid,
    ) -> Result<Vec<String>, ReportAuthorizationError> {
        sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT rp.permission_id
            FROM user_groups ug
            INNER JOIN group_roles gr ON ug.group_id = gr.group_id
            INNER JOIN role_permissions rp ON gr.role_id = rp.role_id
            WHERE ug.user_id = $1
            ORDER BY rp.permission_id
            "#,
        )
        .bind(owner_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|error| {
            ReportAuthorizationError::Resolution(format!(
                "could not resolve the report owner's permissions ({error}); failing closed"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn permission_matrix_is_source_and_intent_specific() {
        assert_eq!(
            required_report_permissions(
                ReportSourceType::Search,
                ReportAuthorizationIntent::Execute
            ),
            &[permissions::SEARCH_EXECUTE]
        );
        assert_eq!(
            required_report_permissions(
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Execute
            ),
            &[permissions::SEARCH_EXECUTE, permissions::DASHBOARDS_VIEW]
        );
        assert_eq!(
            required_report_permissions(ReportSourceType::Search, ReportAuthorizationIntent::Read),
            &[permissions::SEARCH_VIEW]
        );
        assert_eq!(
            required_report_permissions(
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Read
            ),
            &[permissions::SEARCH_VIEW, permissions::DASHBOARDS_VIEW]
        );
    }

    #[test]
    fn raw_sql_classification_matches_the_executable_panel_path() {
        for panel in [
            json!({"queryMode": "piped", "query": "error"}),
            json!({"queryMode": "sql", "query": ""}),
            json!({"queryMode": "sql", "query": "   "}),
            json!({
                "queryMode": "sql",
                "query": "SELECT 1",
                "visualizationType": "obs_metric"
            }),
            json!({
                "queryMode": "sql",
                "query": "SELECT 1",
                "metricConfig": {}
            }),
            json!({"query_mode": "sql", "query": "SELECT 1"}),
        ] {
            assert!(
                !dashboard_panel_executes_search_sql(&panel),
                "panel cannot reach raw SQL: {panel}"
            );
        }
        assert!(dashboard_panel_executes_search_sql(&json!({
            "queryMode": "sql",
            "query": "SELECT 424242 AS authorization_probe",
            "visualizationType": "table"
        })));
    }

    #[test]
    fn raw_sql_classification_obeys_the_execution_panel_cap() {
        let mut panels = vec![
            json!({
                "queryMode": "piped",
                "query": "error",
                "visualizationType": "table"
            });
            MAX_DASHBOARD_PANELS
        ];
        panels.push(json!({
            "queryMode": "sql",
            "query": "SELECT 1",
            "visualizationType": "table"
        }));
        let mut dashboard = Dashboard {
            id: Uuid::now_v7(),
            name: "panel-cap-test".to_string(),
            description: None,
            layout: json!({}),
            panels: serde_json::Value::Array(panels),
            refresh_interval: None,
            owner_id: None,
            visibility: "private".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        assert!(
            !dashboard_executes_search_sql(&dashboard),
            "an ignored panel beyond the execution cap must not require search:sql"
        );

        dashboard.panels[MAX_DASHBOARD_PANELS - 1] = json!({
            "queryMode": "sql",
            "query": "SELECT 1",
            "visualizationType": "table"
        });
        assert!(
            dashboard_executes_search_sql(&dashboard),
            "an executable panel inside the cap must require search:sql"
        );
    }
}

#[cfg(test)]
mod signals_authorization_tests {
    use super::*;
    use serde_json::json;

    /// NAN-5612: a report run refuses dataset=signals unless the owner holds
    /// detections:view right now.
    #[test]
    fn report_runs_need_detections_view_for_signals() {
        let without = ReportExecutionAuthorization::search(false)
            .with_owner_permissions(&[permissions::SEARCH_EXECUTE.to_string()]);
        assert!(without.signals_denied());
        let with = ReportExecutionAuthorization::search(false).with_owner_permissions(&[
            permissions::SEARCH_EXECUTE.to_string(),
            permissions::DETECTIONS_VIEW.to_string(),
        ]);
        assert!(!with.signals_denied());
    }

    /// R2-14: ReportExecutionAuthorization defaults fail-closed for `enrichments:view`
    /// and reflects the owner's live permission grant.
    #[test]
    fn report_execution_authorization_tracks_enrichments_view_fail_closed() {
        let bare = ReportExecutionAuthorization::search(true);
        assert!(bare.requires_enrichments_view());
        assert!(!bare.owner_allows_enrichment_views());

        let without = ReportExecutionAuthorization::search(true)
            .with_owner_permissions(&[permissions::SEARCH_EXECUTE.to_string()]);
        assert!(!without.owner_allows_enrichment_views());

        let with = ReportExecutionAuthorization::search(true).with_owner_permissions(&[
            permissions::SEARCH_EXECUTE.to_string(),
            permissions::ENRICHMENTS_VIEW.to_string(),
        ]);
        assert!(with.owner_allows_enrichment_views());
    }

    /// R2-14: AST classifier catches direct/nested `| resolve_identity`, `| asset`,
    /// `resolve_identity(...)`, and fails closed on parse errors or missing queries.
    #[test]
    fn r2_14_npl_identity_enrichment_classifier_detects_direct_nested_and_parse_errors() {
        for privileged in [
            "class_uid=4001 | resolve_identity",
            "class_uid=4001 | resolve-identity field=src_endpoint.ip",
            "src_endpoint.ip=\"10.0.0.5\" | asset",
            "dataset=logs class_uid=4001 | resolve_identity | head 50",
            "class_uid=4001 | eval host=resolve_identity(src_endpoint.ip)",
            "class_uid=4001 | join src_endpoint.ip [ search class_uid=3002 | resolve_identity ]",
            "class_uid=4001 | append [ search class_uid=3002 | asset ]",
            "src_endpoint.ip IN [ search class_uid=4001 | resolve_identity | fields src_endpoint.ip ]",
            // Unparseable nPL must fail closed!
            "not valid nPL ((( | | |",
            "class_uid=4001 | where (",
        ] {
            assert!(
                npl_query_requires_enrichments_view(privileged),
                "expected enrichments:view requirement (or fail-closed parse error) for: {privileged}"
            );
        }

        for plain in [
            "class_uid=3002 | stats count by user.name | sort -count | head 100",
            "dataset=signals class_uid=2004 | table timestamp, severity",
            "error | timechart span=1h count",
            "message=\"resolve_identity\" | head 10",
            "",
            "   ",
        ] {
            assert!(
                !npl_query_requires_enrichments_view(plain),
                "plain query must not require enrichments:view: {plain}"
            );
        }

        // Missing or blank search-report query fails closed on artifact reads.
        assert!(report_search_query_requires_enrichments_view(None));
        assert!(report_search_query_requires_enrichments_view(Some("   ")));
        assert!(!report_search_query_requires_enrichments_view(Some(
            "class_uid=3002 | head 10"
        )));
    }

    /// R2-14: SQL and dashboard classifiers catch `entity_directory_*` views,
    /// piped identity panels, fail closed on SQL/nPL parse errors, and respect the panel cap.
    #[test]
    fn r2_14_sql_and_dashboard_classifiers_enforce_enrichments_view_fail_closed() {
        for privileged_sql in [
            "SELECT * FROM entity_directory_leases LIMIT 10",
            "SELECT * FROM ENTITY_DIRECTORY_SENSORS",
            "SELECT ip FROM \"entity_directory_leases\" WHERE $__timeFilter(timestamp)",
            "SELECT * FROM ocsf_events JOIN `entity_directory_sensors` ON 1=1",
            // Unterminated string literal -> tokenizer error -> fail closed!
            "SELECT 'unterminated FROM ocsf_events",
        ] {
            assert!(
                sql_query_requires_enrichments_view(privileged_sql),
                "expected enrichments:view requirement for SQL: {privileged_sql}"
            );
        }

        for plain_sql in [
            "SELECT count() FROM ocsf_events WHERE $__timeFilter(timestamp)",
            "SELECT 'entity_directory_leases' AS label FROM ocsf_events LIMIT 5",
            "",
        ] {
            assert!(
                !sql_query_requires_enrichments_view(plain_sql),
                "plain SQL must not require enrichments:view: {plain_sql}"
            );
        }

        // Metric widgets are not executed and must not require enrichments:view.
        assert!(!dashboard_panel_requires_enrichments_view(&json!({
            "queryMode": "piped",
            "query": "class_uid=4001 | resolve_identity",
            "visualizationType": "obs_metric"
        })));
        // Empty query panels are not executed.
        assert!(!dashboard_panel_requires_enrichments_view(&json!({
            "queryMode": "piped",
            "query": "   ",
            "visualizationType": "table"
        })));
        // Piped identity panel requires enrichments:view.
        assert!(dashboard_panel_requires_enrichments_view(&json!({
            "queryMode": "piped",
            "query": "class_uid=4001 | resolve_identity | head 20",
            "visualizationType": "table"
        })));
        // Raw-SQL entity_directory panel requires enrichments:view.
        assert!(dashboard_panel_requires_enrichments_view(&json!({
            "queryMode": "sql",
            "query": "SELECT * FROM entity_directory_leases LIMIT 5",
            "visualizationType": "table"
        })));

        // Respect MAX_DASHBOARD_PANELS cap.
        let mut panels = vec![
            json!({
                "queryMode": "piped",
                "query": "class_uid=3002 | head 5",
                "visualizationType": "table"
            });
            MAX_DASHBOARD_PANELS
        ];
        panels.push(json!({
            "queryMode": "piped",
            "query": "class_uid=4001 | resolve_identity",
            "visualizationType": "table"
        }));
        let mut dashboard = Dashboard {
            id: Uuid::now_v7(),
            name: "r2-14-panel-cap".to_string(),
            description: None,
            layout: json!({}),
            panels: serde_json::Value::Array(panels),
            refresh_interval: None,
            owner_id: None,
            visibility: "private".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        assert!(!dashboard_requires_enrichments_view(&dashboard));
        dashboard.panels[MAX_DASHBOARD_PANELS - 1] = json!({
            "queryMode": "piped",
            "query": "class_uid=4001 | resolve_identity",
            "visualizationType": "table"
        });
        assert!(dashboard_requires_enrichments_view(&dashboard));
    }

    /// NAN-6252 / Fable P1-1: dashboards using unquoted `field=$var` variables
    /// must substitute declared `layout.variables` defaults before AST parsing
    /// so non-privileged scheduled dashboard reports are not wrongly rejected
    /// with 403 `enrichments:view`, while privileged panels or undeclared/broken
    /// queries still fail closed.
    #[test]
    fn nan_6252_dashboard_enrichments_classifier_substitutes_declared_variable_defaults() {
        let now = chrono::Utc::now();
        let make_dashboard = |layout: serde_json::Value, panels: serde_json::Value| Dashboard {
            id: Uuid::now_v7(),
            name: "var-authz-test".to_string(),
            description: None,
            layout,
            panels,
            refresh_interval: None,
            owner_id: None,
            visibility: "private".to_string(),
            created_at: now,
            updated_at: now,
        };

        let layout_vars = json!({
            "variables": [
                { "name": "source", "label": "Source", "type": "query", "defaultValue": "windows_sysmon" },
                { "name": "user", "label": "User", "type": "text", "defaultValue": "" }
            ]
        });

        // Canonical unquoted `$source` and empty `$user` reduce to valid nPL with no enrichments.
        let plain_vars_dashboard = make_dashboard(
            layout_vars.clone(),
            json!([
                {
                    "queryMode": "piped",
                    "query": "metadata.log_source=$source (user.name=$user OR actor.user.name=$user) | stats count()",
                    "visualizationType": "table"
                },
                {
                    "queryMode": "sql",
                    "query": "SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND \"user.name\" = $user",
                    "visualizationType": "single_value"
                }
            ]),
        );
        assert!(
            !dashboard_requires_enrichments_view(&plain_vars_dashboard),
            "canonical unquoted field=$var dashboard without identity enrichment must not fail closed"
        );

        // A dashboard with variables that DOES use `| resolve_identity` must still require enrichments:view.
        let privileged_vars_dashboard = make_dashboard(
            layout_vars.clone(),
            json!([
                {
                    "queryMode": "piped",
                    "query": "metadata.log_source=$source (user.name=$user OR actor.user.name=$user) | resolve_identity | stats count()",
                    "visualizationType": "table"
                }
            ]),
        );
        assert!(dashboard_requires_enrichments_view(&privileged_vars_dashboard));

        // Undeclared `$unknown` fails nPL parsing -> fails closed (`true`).
        let undeclared_dashboard = make_dashboard(
            layout_vars.clone(),
            json!([
                {
                    "queryMode": "piped",
                    "query": "metadata.log_source=$undeclared_var | stats count()",
                    "visualizationType": "table"
                }
            ]),
        );
        assert!(dashboard_requires_enrichments_view(&undeclared_dashboard));

        // Fable R2 P2-1: DuckDB SQL (`standard_conforming_strings = true`) with trailing
        // backslash in `'C:\Windows\'` followed by `AND "user.name" = '$user'` must tokenize
        // cleanly under `SqlDialect::DuckDb` (not fail closed as unterminated ClickHouse string)
        // while STILL catching real `entity_directory_leases` references after `'C:\Windows\'`!
        let duckdb_plain = make_dashboard(
            layout_vars.clone(),
            json!([
                {
                    "queryMode": "sql",
                    "query": r#"SELECT count() FROM ocsf_events WHERE "file.path" = 'C:\Windows\' AND "user.name" = '$user'"#,
                    "visualizationType": "single_value"
                }
            ]),
        );
        assert!(
            !dashboard_requires_enrichments_view_for_dialect(&duckdb_plain, SqlDialect::DuckDb),
            "DuckDB SQL with trailing backslash literal must not fail closed"
        );

        let duckdb_enrichment = make_dashboard(
            layout_vars,
            json!([
                {
                    "queryMode": "sql",
                    "query": r#"SELECT count() FROM entity_directory_leases WHERE "file.path" = 'C:\Windows\' AND "user.name" = '$user'"#,
                    "visualizationType": "single_value"
                }
            ]),
        );
        assert!(
            dashboard_requires_enrichments_view_for_dialect(
                &duckdb_enrichment,
                SqlDialect::DuckDb
            ),
            "DuckDB SQL referencing entity_directory_leases must still require enrichments:view"
        );
    }
}

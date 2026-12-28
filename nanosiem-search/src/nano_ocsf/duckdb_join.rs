// SPDX-License-Identifier: AGPL-3.0-or-later

//! Multi-Branch Gear-2 DuckDB SQL Compiler & Pull-Triggered Streaming Executor for
//! `| join [...]` and `field [NOT] IN [...]` subsearches (v2.6.1 Pillar 2).
//!
//! Eliminates the 10k `DEFAULT_SUBSEARCH_MAXOUT` and 50k `MAX_JOIN_OUTPUT_ROWS` caps in
//! `pipes.rs` by streaming LHS (`branch_id = 0`) and every RHS subsearch (`branch_id = 1..=N`)
//! lazily on demand into a SINGLE embedded DuckDB SQL plan via `ocsf_stream_arrow(hi, lo)`
//! with NVMe `temp_directory` spill, pull-triggered `first_pull` condvars (deadlock-free +
//! bounded peak RAM), full OCSF array-leaf join/IN-subsearch support, and cross-family
//! projection pushdown.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[cfg(test)]
use nano_spool::arrow::datatypes::Field;
use nano_spool::arrow::datatypes::{DataType, Schema};
use nano_spool::arrow::record_batch::RecordBatch;
use nano_spool::query::gear1::{query_cpu_pool_par_map, QueryTelemetry};
use nano_spool::query::gear2_duckdb::{
    check_cross_tenant_select_all_width, gear2_max_result_bytes, prune_cold_segments,
    ColdQueryStats, DuckDbConcurrencyGate, DuckDbConfig, DuckDbStreamInput,
    EXECUTED_GEAR_GEAR2_DUCKDB,
};
use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::storage::dremel::{normalize_array_path, ArrayStructStripe, UNMAPPED_TAIL_COLUMN};
use nano_spool::storage::{ColdSegmentRef, ObjectStore, SegmentReader};
use nano_spool::types::{FilterExpr, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::{
    AggFunc as CoreAggFunc, Command, Dataset, JoinType, Query, SearchExpr,
};
use serde_json::{Map, Value};

use super::adapter::is_detection_finding_source_name;
use super::agentlane::AgentLaneCancelToken;
use super::duckdb_pushdown::{
    acquire_duckdb_gate_with_cancel, build_cold_json_record_batch, build_row_source_type_lookup,
    check_cancel, coerce_branch, collect_cmd_input_cols, collect_hot_stripe_tasks,
    collect_narrow_late_mat_columns, collect_required_columns_for_duckdb,
    collect_restricted_2004_cold_rows, compile_duckdb_stage_sequence,
    compute_wide_output_columns_and_drops, decode_array_leaf_json_value, decode_hot_stripe_task,
    decode_row_addr, dtype_to_sql_val_type, epoch_ms_rfc3339_sql,
    finalize_scan_col_specs_and_schema, hot_stripe_wave_size_for, infer_column_specs,
    is_internal_envelope_disk_col, is_late_materialization_eligible, is_non_empty_json,
    json_value_cost, merge_types, needs_unmapped_tail_for_logical, probe_cold_parquet_schema,
    push_array_paths_for_logical, push_physical_cols_for_logical, quote_ident,
    resolve_array_leaf_in_stripe, restore_duckdb_col_names, result_column_names,
    split_duckdb_memory_limit, stream_cold_parquet_into_channel, stripe_view_cell_to_json,
    unpack_unmapped_tail_into_row, unwind_query_parts, val_to_i64, val_to_u64, CompiledDuckDbSql, DuckDbPushdownResult,
    HotStripeDecodeOutcome, LateMatMode, PooledInterruptScope, PushdownStripeView, ScanColSpec,
    SearchLane, SqlCompileState, SqlValType, HOT_STRIPE_CHANNEL_CAP, HYDRATE_CHUNK_ROWS,
    MAX_DUCKDB_SUBSEARCH_BRANCHES, ROW_ADDR_COL,
};
use super::fields::{
    format_epoch_ms_rfc3339, is_internal_storage_column, map_udm_to_ocsf_field_for_class,
    udm_filter_candidate_fields,
};

// ============================================================================
// Branch Extraction & Public Multi-Branch Contracts
// ============================================================================

/// Semantic role of an extracted subsearch branch (`1..=N`).
#[derive(Debug, Clone)]
pub(crate) enum SubsearchBranchKind {
    Join {
        join_fields: Vec<String>,
        /// Minimal non-key columns needed from this join's output by downstream stages when a
        /// narrowing stage (`| stats`, `| table`, `| fields +`) follows the join; `None` when
        /// downstream passes through raw columns (`SELECT *`).
        downstream_whitelist: Option<BTreeSet<String>>,
        /// Optional `maxout=N` RHS row cap specified on the `| join` command.
        maxout: Option<usize>,
    },
    InSubsearch {
        outer_field: String,
        return_field: Option<String>,
        return_limit: Option<usize>,
    },
}

/// Extracted subsearch branch specification in deterministic pre-order matching SQL compilation.
#[derive(Debug, Clone)]
pub(crate) struct SubsearchBranchSpec {
    pub branch_id: usize,
    pub query: Query,
    pub kind: SubsearchBranchKind,
}

/// Compiled per-branch runtime input passed by `backend.rs` / `detections.rs` into
/// [`execute_duckdb_pushdown_multi_branch`].
///
/// Branch `0` is the outer LHS query; branches `1..=N` correspond 1-to-1 with the specs returned
/// by [`extract_duckdb_subsearch_branches`].
pub(crate) struct DuckDbBranchInput<'a> {
    pub branch_id: usize,
    pub scan_filter: &'a FilterExpr,
    pub stages: &'a [Command],
    pub segments: &'a [Arc<SegmentReader>],
    pub cold_segments: &'a [ColdSegmentRef],
    pub rbac: &'a RbacScope,
    pub time_range: (Option<i64>, Option<i64>),
    pub class_uid_hint: Option<u32>,
    pub is_raw_output: bool,
    pub required_cols_override: Option<BTreeSet<String>>,
}

/// Extract all `| join [...]` and `field [NOT] IN [...]` subsearch branches in deterministic
/// pre-order (`branch_id = 1..=N`), matching multi-branch SQL compilation order 1-to-1 and
/// enforcing `<= MAX_DUCKDB_SUBSEARCH_BRANCHES`.
///
/// Trailing `| return [N] [$field]` stages on `IN [...]` subsearches are peeled into
/// `SubsearchBranchKind::InSubsearch { return_field, return_limit }` so `spec.query` compiles
/// cleanly into DuckDB pushdown stages without hitting `Command::Return`.
pub(crate) fn extract_duckdb_subsearch_branches(
    stages: &[Command],
) -> Result<Vec<SubsearchBranchSpec>, String> {
    let mut out = Vec::new();
    let mut next_id = 1usize;

    for (idx, cmd) in stages.iter().enumerate() {
        walk_command_extract(cmd, &stages[idx + 1..], &mut next_id, &mut out)?;
    }

    Ok(out)
}

fn push_branch_spec(
    out: &mut Vec<SubsearchBranchSpec>,
    next_id: &mut usize,
    query: Query,
    kind: SubsearchBranchKind,
) -> Result<(), String> {
    if out.len() >= MAX_DUCKDB_SUBSEARCH_BRANCHES {
        return Err(format!(
            "Multi-branch DuckDB pushdown supports at most {MAX_DUCKDB_SUBSEARCH_BRANCHES} \
             subsearch branches (`| join` / `IN [...]`)"
        ));
    }
    let branch_id = *next_id;
    *next_id += 1;
    out.push(SubsearchBranchSpec {
        branch_id,
        query,
        kind,
    });
    Ok(())
}

fn strip_trailing_return(query: &Query) -> Result<(Query, Option<String>, Option<usize>), String> {
    if let Query::Piped {
        source,
        command: Command::Return { count, fields },
    } = query
    {
        if fields.len() > 1 {
            return Err(format!(
                "`return {}`: an `IN [...]` subsearch matches one field; return at most one field",
                fields.join(", ")
            ));
        }
        let return_field = fields
            .first()
            .map(|f| f.trim().trim_start_matches('$').to_string())
            .filter(|f| !f.is_empty());
        // ClickHouse parity: `| return f` parses with `count == 1` and returns ALL distinct values;
        // explicit `| return N f` (`N > 1`) caps distinct values at `N`.
        let return_limit = (*count > 1).then_some(*count);
        Ok(((**source).clone(), return_field, return_limit))
    } else {
        Ok((query.clone(), None, None))
    }
}

fn walk_query_extract(
    query: &Query,
    next_id: &mut usize,
    out: &mut Vec<SubsearchBranchSpec>,
) -> Result<(), String> {
    let (base_search, cmds) = unwind_query_parts(query);
    walk_search_expr_extract(base_search, next_id, out)?;
    for (idx, cmd) in cmds.iter().enumerate() {
        let tail: Vec<Command> = cmds[idx + 1..].iter().map(|c| (*c).clone()).collect();
        walk_command_extract(cmd, &tail, next_id, out)?;
    }
    Ok(())
}

fn walk_search_expr_extract(
    expr: &SearchExpr,
    next_id: &mut usize,
    out: &mut Vec<SubsearchBranchSpec>,
) -> Result<(), String> {
    match expr {
        SearchExpr::InSubsearch {
            field, subsearch, ..
        } => {
            let (clean_query, return_field, return_limit) = strip_trailing_return(subsearch)?;
            push_branch_spec(
                out,
                next_id,
                clean_query.clone(),
                SubsearchBranchKind::InSubsearch {
                    outer_field: field.clone(),
                    return_field,
                    return_limit,
                },
            )?;
            walk_query_extract(&clean_query, next_id, out)?;
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            walk_search_expr_extract(l, next_id, out)?;
            walk_search_expr_extract(r, next_id, out)?;
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            walk_search_expr_extract(inner, next_id, out)?;
        }
        _ => {}
    }
    Ok(())
}

fn walk_command_extract(
    cmd: &Command,
    tail: &[Command],
    next_id: &mut usize,
    out: &mut Vec<SubsearchBranchSpec>,
) -> Result<(), String> {
    match cmd {
        Command::Where { condition } => walk_search_expr_extract(condition, next_id, out),
        Command::Join {
            fields,
            subsearch,
            maxout,
            ..
        } => {
            let downstream_whitelist = compute_join_downstream_whitelist(tail);
            push_branch_spec(
                out,
                next_id,
                (**subsearch).clone(),
                SubsearchBranchKind::Join {
                    join_fields: fields.clone(),
                    downstream_whitelist,
                    maxout: *maxout,
                },
            )?;
            walk_query_extract(subsearch, next_id, out)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Compute the minimal column whitelist needed from a `| join` stage's output when a downstream
/// narrowing stage (`stats`, `chart`, `timechart`, `top`, `rare`, `table`, `fields +`) follows.
/// Returns `None` if raw output passes through or a downstream keyword search needs all text.
fn compute_join_downstream_whitelist(tail: &[Command]) -> Option<BTreeSet<String>> {
    let mut derived: BTreeSet<String> = BTreeSet::new();
    let mut cols: BTreeSet<String> = BTreeSet::new();
    let mut needs_all_text = false;
    let mut has_narrowing_stage = false;

    for cmd in tail {
        collect_cmd_input_cols(
            cmd,
            None,
            &mut derived,
            &mut cols,
            &mut needs_all_text,
            &mut has_narrowing_stage,
        );
        if needs_all_text {
            return None;
        }
        if has_narrowing_stage {
            break;
        }
    }

    if !has_narrowing_stage {
        return None;
    }

    // Expand every whitelisted column across all cross-class UDM alias candidates so an RHS branch
    // with a different OCSF class (e.g. `user.name` on 3002 vs `actor.user.name` on 1007) retains
    // its matching column.
    let mut expanded = BTreeSet::new();
    for c in cols {
        for cand in udm_filter_candidate_fields(&c, None) {
            expanded.insert(cand.into_owned());
        }
        expanded.insert(c);
    }
    Some(expanded)
}

// ============================================================================
// Shared Array-Leaf SQL & Multi-Branch SQL Compiler
// ============================================================================

/// Convert a scalar `VARCHAR`, JSON-encoded `is_array_leaf` (`""`, `"single"`, or `'["a","b"]'`),
/// or native `VARCHAR[]` (`SqlValType::List`) SQL expression into a clean, non-null `VARCHAR[]`
/// list with empty strings and NULL elements stripped.
pub(super) fn array_leaf_to_list_sql(expr: &str, ty: SqlValType, is_array_leaf: bool) -> String {
    if ty == SqlValType::List {
        return format!(
            "COALESCE(list_filter(CAST(({expr}) AS VARCHAR[]), lambda __x: __x IS NOT NULL AND __x <> ''), CAST([] AS VARCHAR[]))"
        );
    }
    let as_str = if ty == SqlValType::Str {
        expr.to_string()
    } else {
        format!("CAST(({expr}) AS VARCHAR)")
    };
    if is_array_leaf {
        format!(
            "(CASE \
               WHEN ({as_str}) IS NULL OR ({as_str}) = '' THEN CAST([] AS VARCHAR[]) \
               WHEN starts_with(({as_str}), '[') AND suffix(({as_str}), ']') AND TRY(json_type(({as_str}))) = 'ARRAY' \
                 THEN COALESCE(list_filter(CAST(from_json(({as_str}), '[\"VARCHAR\"]') AS VARCHAR[]), lambda __x: __x IS NOT NULL AND __x <> ''), CAST([] AS VARCHAR[])) \
               ELSE [({as_str})] \
             END)"
        )
    } else {
        format!(
            "(CASE \
               WHEN ({as_str}) IS NULL OR ({as_str}) = '' THEN CAST([] AS VARCHAR[]) \
               ELSE [({as_str})] \
             END)"
        )
    }
}

/// Coerce an expression for a colliding join column into a unified `SqlValType` (handling
/// `SqlValType::List` safely in addition to `coerce_branch`).
fn coerce_join_col_expr(
    expr: String,
    from: SqlValType,
    to: SqlValType,
    is_array_leaf: bool,
) -> String {
    if from == to {
        return expr;
    }
    if to == SqlValType::List {
        let list_sql = array_leaf_to_list_sql(&expr, from, is_array_leaf);
        // Preserve SQL NULL on unmatched OUTER/LEFT rows so `COALESCE` falls through cleanly.
        return format!("(CASE WHEN ({expr}) IS NULL THEN NULL ELSE {list_sql} END)");
    }
    coerce_branch(expr, from, to)
}

/// Compiled schema & relation metadata for one branch passed to [`compile_multi_branch_duckdb_pipeline`].
pub(super) struct CompiledBranchInput<'a> {
    #[allow(dead_code)]
    pub(super) branch_id: usize,
    pub(super) base_rel: String,
    pub(super) input_cols: &'a [String],
    pub(super) input_types: &'a HashMap<String, DataType>,
    pub(super) array_leaf_cols: &'a HashSet<String>,
    pub(super) logical_to_duckdb: &'a HashMap<String, String>,
    pub(super) duckdb_to_logical: &'a HashMap<String, String>,
    pub(super) stages: &'a [Command],
    pub(super) start_ms: Option<i64>,
    pub(super) end_ms: Option<i64>,
    pub(super) class_uid_hint: Option<u32>,
}

struct CompiledSubBranch {
    rel: String,
    st: SqlCompileState,
    has_prior_order: bool,
    explicit_id_projection: bool,
}

fn is_stripped_rhs_internal_col(col: &str, preserve_id: bool) -> bool {
    if col == "_id" {
        return !preserve_id;
    }
    matches!(
        col,
        "_json_meta" | "unmapped_tail" | "_all_text_leaves" | "_row_addr"
    ) || col.starts_with("__nano_")
}

fn is_system_in_subsearch_col(col: &str) -> bool {
    matches!(
        col,
        "_id"
            | "id"
            | "event_time_ms"
            | "_event_time_ms"
            | "ingest_time_ms"
            | "_ingest_time_ms"
            | "class_uid"
            | "_class_uid"
            | "source_type"
            | "_source_type"
            | "_json_meta"
            | "unmapped_tail"
            | "_all_text_leaves"
            | "_row_addr"
    ) || col.starts_with("__nano_")
}

/// Detect trailing `| stats values(f) [by ...]` whose values can be unwrapped directly to `f`
/// (avoiding the 100-item `values()` display cap and matching ClickHouse `returned_values_field`).
fn match_trailing_values_stats_field(
    last: &Command,
    explicit_return_field: Option<&str>,
    outer_field: &str,
    rhs_class_uid_hint: Option<u32>,
) -> Option<String> {
    let Command::Stats {
        aggregations,
        group_by,
    } = last
    else {
        return None;
    };
    let [agg] = aggregations.as_slice() else {
        return None;
    };
    if agg.func != CoreAggFunc::Values || agg.condition.is_some() || agg.field_expr.is_some() {
        return None;
    }
    let raw_f = agg.field.as_deref()?.trim();
    if raw_f.is_empty() || raw_f == "*" {
        return None;
    }
    let alias = agg.output_alias();
    if let Some(rf) = explicit_return_field {
        let rf_t = rf.trim();
        if rf_t == raw_f || rf_t == alias {
            return Some(raw_f.to_string());
        }
        return None;
    }
    let no_group_by = group_by.as_ref().is_none_or(|gb| gb.is_empty());
    let outer_t = outer_field.trim();
    if no_group_by
        || outer_t == raw_f
        || outer_t == alias
        || map_udm_to_ocsf_field_for_class(outer_t, rhs_class_uid_hint)
            == map_udm_to_ocsf_field_for_class(raw_f, rhs_class_uid_hint)
    {
        return Some(raw_f.to_string());
    }
    None
}

/// Compile a full multi-branch DuckDB SQL pipeline (`WITH ... SELECT ...`) over `branches[0]`
/// (LHS) and `branches[1..=N]` (RHS subsearches in deterministic pre-order).
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_multi_branch_duckdb_pipeline(
    branches: &[CompiledBranchInput<'_>],
    now_ms: i64,
    outer_limit: Option<usize>,
    late_mat_narrow_output: bool,
) -> Result<CompiledDuckDbSql, String> {
    let lhs = branches
        .first()
        .ok_or_else(|| "multi-branch DuckDB compilation requires at least branch 0 (LHS)".to_string())?;
    let mut ctes: Vec<String> = Vec::new();
    let next_branch_id = Cell::new(1usize);

    let (prev_rel, st, is_aggregated, _has_prior_order) = compile_branch_pipeline(
        0,
        branches,
        now_ms,
        &next_branch_id,
        &mut ctes,
        None,
    )?;

    if next_branch_id.get() != branches.len() {
        return Err(format!(
            "multi-branch DuckDB compilation consumed {} branches but {} were supplied",
            next_branch_id.get(),
            branches.len()
        ));
    }

    let visible: Vec<String> = if late_mat_narrow_output {
        let mut out = Vec::with_capacity(1 + st.derived_fields.len());
        if st.has_col(ROW_ADDR_COL) {
            out.push(ROW_ADDR_COL.to_string());
        }
        for c in &st.cur_cols {
            if c != ROW_ADDR_COL && c != "_all_text_leaves" && st.derived_fields.contains(c) {
                out.push(c.clone());
            }
        }
        out
    } else {
        st.cur_cols
            .iter()
            .filter(|c| c.as_str() != "_all_text_leaves" && !c.starts_with("__nano_"))
            .cloned()
            .collect()
    };

    let has_epoch_out = is_aggregated
        && visible
            .iter()
            .any(|c| st.epoch_ms_cols.contains(c) && st.col_type(c) == SqlValType::Int);
    let final_proj = if has_epoch_out {
        visible
            .iter()
            .map(|c| {
                if st.epoch_ms_cols.contains(c) && st.col_type(c) == SqlValType::Int {
                    format!(
                        "{} AS {}",
                        epoch_ms_rfc3339_sql(&quote_ident(c)),
                        quote_ident(c)
                    )
                } else {
                    quote_ident(c)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    } else if visible.is_empty() {
        "*".to_string()
    } else {
        visible
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let has_explicit_order_or_limit = lhs.stages.iter().any(|c| {
        matches!(
            c,
            Command::Sort { .. }
                | Command::Head { .. }
                | Command::Tail { .. }
                | Command::Reverse
                | Command::Sample { .. }
                | Command::Top { .. }
                | Command::Rare { .. }
        )
    });
    let default_order = if !is_aggregated && st.has_col("__nano_left_ord") {
        " ORDER BY \"__nano_left_ord\" ASC NULLS LAST"
    } else if !is_aggregated && !has_explicit_order_or_limit && st.has_col("event_time_ms") {
        " ORDER BY \"event_time_ms\" DESC NULLS LAST"
    } else {
        ""
    };
    let final_limit = outer_limit
        .filter(|&n| n < i64::MAX as usize)
        .map(|n| format!(" LIMIT {n}"))
        .unwrap_or_default();

    let sql = if ctes.is_empty() {
        format!("SELECT {final_proj} FROM {prev_rel}{default_order}{final_limit}")
    } else {
        format!(
            "WITH {} SELECT {final_proj} FROM {prev_rel}{default_order}{final_limit}",
            ctes.join(", ")
        )
    };

    Ok(CompiledDuckDbSql {
        sql,
        output_cols: visible,
        output_array_leaf_cols: if is_aggregated {
            HashSet::new()
        } else {
            st.array_leaf_cols
        },
        output_duckdb_to_logical: st.duckdb_to_logical,
        is_aggregated,
    })
}

fn compile_branch_pipeline(
    branch_id: usize,
    branches: &[CompiledBranchInput<'_>],
    now_ms: i64,
    next_branch_id: &Cell<usize>,
    ctes: &mut Vec<String>,
    stages_override: Option<&[Command]>,
) -> Result<(String, SqlCompileState, bool, bool), String> {
    let b = branches
        .get(branch_id)
        .ok_or_else(|| format!("missing compiled branch input for branch_id={branch_id}"))?;
    let cur_types: HashMap<String, SqlValType> = b
        .input_types
        .iter()
        .map(|(k, dt)| (k.clone(), dtype_to_sql_val_type(dt)))
        .collect();
    let mut st = SqlCompileState {
        now_ms,
        start_ms: b.start_ms,
        end_ms: b.end_ms,
        class_uid_hint: b.class_uid_hint,
        cur_cols: b.input_cols.to_vec(),
        cur_types,
        array_leaf_cols: b.array_leaf_cols.clone(),
        derived_fields: BTreeSet::new(),
        agg_alias_by_call: HashMap::new(),
        time_bucket_aliases: HashSet::new(),
        epoch_ms_cols: HashSet::new(),
        logical_to_duckdb: b.logical_to_duckdb.clone(),
        duckdb_to_logical: b.duckdb_to_logical.clone(),
    };

    let stages = stages_override.unwrap_or(b.stages);
    if stages.is_empty() {
        return Ok((b.base_rel.clone(), st, false, false));
    }

    let cte_prefix = if branch_id == 0 {
        "_p".to_string()
    } else {
        format!("_b{branch_id}_p")
    };

    let loop_out = compile_duckdb_stage_sequence(
        &mut st,
        &b.base_rel,
        &cte_prefix,
        stages,
        0,
        ctes,
        &mut |cur_st, field, subsearch, negated, sub_ds, ctes_ref| {
            let child_id = next_branch_id.get();
            next_branch_id.set(child_id + 1);
            compile_in_subsearch_sql(
                cur_st,
                field,
                subsearch,
                negated,
                sub_ds,
                child_id,
                branches,
                now_ms,
                next_branch_id,
                ctes_ref,
            )
        },
        &mut |cur_st, prev_rel, cte_name, cmd, lhs_has_prior_order, ctes_ref| {
            let Command::Join {
                join_type,
                fields,
                max,
                overwrite,
                maxout,
                ..
            } = cmd
            else {
                return Err(format!("expected Command::Join, got {cmd:?}"));
            };
            let child_id = next_branch_id.get();
            next_branch_id.set(child_id + 1);
            let (rhs_rel, rhs_st, _rhs_agg, rhs_has_order) =
                compile_branch_pipeline(child_id, branches, now_ms, next_branch_id, ctes_ref, None)?;
            let rhs_explicit_narrowing = branches.get(child_id).is_some_and(|b| {
                b.stages.iter().any(|c| {
                    matches!(
                        c,
                        Command::Stats { .. }
                            | Command::Chart { .. }
                            | Command::Timechart { .. }
                            | Command::Top { .. }
                            | Command::Rare { .. }
                            | Command::Fields { keep: true, .. }
                    ) || matches!(
                        c,
                        Command::Table { fields } if !(fields.len() == 1 && fields[0].name == "*")
                    )
                })
            });
            let explicit_id_projection = rhs_explicit_narrowing && rhs_st.has_col("_id");
            let rhs = CompiledSubBranch {
                rel: rhs_rel,
                st: rhs_st,
                has_prior_order: rhs_has_order,
                explicit_id_projection,
            };
            compile_join_cte(
                cur_st,
                prev_rel,
                lhs_has_prior_order,
                &rhs,
                *join_type,
                fields,
                *max,
                *overwrite,
                *maxout,
                &format!("{cte_name}_j"),
                ctes_ref,
            )
        },
    )?;

    Ok((
        loop_out.prev_rel,
        st,
        loop_out.is_aggregated,
        loop_out.has_prior_order,
    ))
}

/// Compile `field [NOT] IN [subsearch]` into a materialized `_b{k}_keys` CTE and a NULL-safe
/// scalar or array-unnested LHS predicate referencing that CTE.
#[allow(clippy::too_many_arguments)]
fn compile_in_subsearch_sql(
    lhs_st: &SqlCompileState,
    outer_field: &str,
    subsearch_ast: &Query,
    negated: bool,
    _subsearch_dataset: Option<Dataset>,
    child_id: usize,
    branches: &[CompiledBranchInput<'_>],
    now_ms: i64,
    next_branch_id: &Cell<usize>,
    ctes: &mut Vec<String>,
) -> Result<String, String> {
    let rhs_input = branches
        .get(child_id)
        .ok_or_else(|| format!("missing IN subsearch branch input for branch_id={child_id}"))?;

    // Extract optional trailing `Command::Return` metadata from either the original AST node or
    // the compiled `rhs_input.stages` (defensive when callers pass unstripped stages directly).
    let (_, ast_return_field, ast_return_limit) = strip_trailing_return(subsearch_ast)?;
    let (mut rhs_stages, stage_return_field, stage_return_limit) = match rhs_input.stages.split_last()
    {
        Some((Command::Return { count, fields }, body)) => {
            if fields.len() > 1 {
                return Err(format!(
                    "`return {}`: an `IN [...]` subsearch matches one field",
                    fields.join(", ")
                ));
            }
            let rf = fields
                .first()
                .map(|f| f.trim().trim_start_matches('$').to_string())
                .filter(|f| !f.is_empty());
            (body, rf, (*count > 1).then_some(*count))
        }
        _ => (rhs_input.stages, None, None),
    };
    let explicit_return_field = ast_return_field.or(stage_return_field);
    let return_limit = ast_return_limit.or(stage_return_limit);

    // Unwrap trailing `| stats values(f)` so distinct values are never truncated at the 100-item
    // display cap (ClickHouse `returned_values_field` parity).
    let mut unwrapped_values_field: Option<String> = None;
    if let Some((last, prefix)) = rhs_stages.split_last() {
        if let Some(val_f) = match_trailing_values_stats_field(
            last,
            explicit_return_field.as_deref(),
            outer_field,
            rhs_input.class_uid_hint,
        ) {
            rhs_stages = prefix;
            unwrapped_values_field = Some(val_f);
        }
    }

    let (rhs_rel, rhs_st, _rhs_agg, _rhs_ord) = compile_branch_pipeline(
        child_id,
        branches,
        now_ms,
        next_branch_id,
        ctes,
        Some(rhs_stages),
    )?;

    // Resolve the RHS column supplying the `IN` keys.
    let target_col: Option<String> = if let Some(ref uf) = unwrapped_values_field {
        let resolved = rhs_st.resolve_col(uf);
        if rhs_st.has_col(&resolved) {
            Some(resolved)
        } else {
            rhs_st.has_col(uf).then(|| uf.clone())
        }
    } else if let Some(ref rf) = explicit_return_field {
        let resolved = rhs_st.resolve_col(rf);
        if rhs_st.has_col(&resolved) {
            Some(resolved)
        } else if rhs_st.has_col(rf) {
            Some(rf.clone())
        } else {
            rhs_st
                .resolve_filter_candidates(rf)
                .into_iter()
                .find(|c| rhs_st.has_col(c))
        }
    } else {
        let trimmed = outer_field.trim();
        let exact = rhs_st.has_col(trimmed).then(|| trimmed.to_string());
        let resolved_match = exact.or_else(|| {
            let r = rhs_st.resolve_col(trimmed);
            rhs_st.has_col(&r).then_some(r)
        });
        let cand_match = resolved_match.or_else(|| {
            rhs_st
                .resolve_filter_candidates(trimmed)
                .into_iter()
                .find(|c| rhs_st.has_col(c))
        });
        // Fallback for projected subsearches (`| fields`, `| table`, `| stats`): pick the single
        // (or first) non-system column, matching `pipes::extract_in_subsearch_values`.
        // When the subsearch explicitly projected a single `id`/`_id` column (e.g. `| table id`),
        // preserve it instead of stripping it as envelope metadata (NAN-6241).
        cand_match.or_else(|| {
            rhs_st
                .cur_cols
                .iter()
                .find(|c| !is_system_in_subsearch_col(c))
                .cloned()
                .or_else(|| {
                    let visible: Vec<&String> = rhs_st
                        .cur_cols
                        .iter()
                        .filter(|c| !c.starts_with("__nano_") && c.as_str() != "_row_addr")
                        .collect();
                    if visible.len() == 1 && matches!(visible[0].as_str(), "_id" | "id") {
                        Some(visible[0].clone())
                    } else {
                        None
                    }
                })
        })
    };

    let keys_cte_name = format!("_b{child_id}_keys");
    let keys_cte_q = quote_ident(&keys_cte_name);
    let lim = return_limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default();

    let keys_body = match target_col {
        Some(ref r_col) if rhs_st.has_col(r_col) => {
            let r_ty = rhs_st.col_type(r_col);
            let r_is_arr_leaf = rhs_st.array_leaf_cols.contains(r_col);
            if r_is_arr_leaf || r_ty == SqlValType::List {
                let list_sql = array_leaf_to_list_sql(
                    &format!("_r.{}", quote_ident(r_col)),
                    r_ty,
                    r_is_arr_leaf,
                );
                format!(
                    "SELECT DISTINCT LOWER(CAST(_l.\"__k\" AS VARCHAR)) AS \"__k\" \
                     FROM {rhs_rel} AS _r \
                     INNER JOIN LATERAL (SELECT elem AS \"__k\" FROM unnest({list_sql}) AS _u(elem)) AS _l ON TRUE \
                     WHERE _l.\"__k\" IS NOT NULL AND CAST(_l.\"__k\" AS VARCHAR) <> ''{lim}"
                )
            } else {
                let q = quote_ident(r_col);
                let raw_v = if r_ty == SqlValType::Str {
                    q.clone()
                } else {
                    format!("CAST({q} AS VARCHAR)")
                };
                format!(
                    "SELECT DISTINCT LOWER({raw_v}) AS \"__k\" \
                     FROM {rhs_rel} \
                     WHERE {q} IS NOT NULL AND {raw_v} <> ''{lim}"
                )
            }
        }
        _ => "SELECT CAST(NULL AS VARCHAR) AS \"__k\" WHERE FALSE".to_string(),
    };

    ctes.push(format!("{keys_cte_q} AS MATERIALIZED ({keys_body})"));

    // Resolve outer LHS candidates (expanding cross-class legacy aliases like `user`/`domain`).
    let candidates: Vec<String> = lhs_st.resolve_filter_candidates(outer_field);

    let mut pred_parts = Vec::with_capacity(candidates.len());
    for col in &candidates {
        if !lhs_st.has_col(col) {
            pred_parts.push(if negated { "TRUE" } else { "FALSE" }.to_string());
            continue;
        }
        let l_ty = lhs_st.col_type(col);
        let l_is_arr_leaf = lhs_st.array_leaf_cols.contains(col);
        if l_is_arr_leaf || l_ty == SqlValType::List {
            let list_sql = array_leaf_to_list_sql(&quote_ident(col), l_ty, l_is_arr_leaf);
            let exists_kw = if negated { "NOT EXISTS" } else { "EXISTS" };
            pred_parts.push(format!(
                "({exists_kw} (SELECT 1 FROM unnest({list_sql}) AS _u(elem) WHERE LOWER(CAST(_u.elem AS VARCHAR)) IN (SELECT \"__k\" FROM {keys_cte_q})))"
            ));
        } else {
            // `_b{k}_keys` strictly excludes NULL and `''` and lowercases keys, and
            // `LOWER(COALESCE(..., ''))` makes BOTH `IN` and `NOT IN` NULL-safe and
            // case-insensitive (matching the eager `gear2_duckdb.rs` / `pipes.rs` path!).
            let lhs_v = format!("LOWER({})", lhs_st.col_as_varchar_sql(col));
            let in_kw = if negated { "NOT IN" } else { "IN" };
            pred_parts.push(format!(
                "({lhs_v} {in_kw} (SELECT \"__k\" FROM {keys_cte_q}))"
            ));
        }
    }

    if pred_parts.is_empty() {
        Ok(if negated { "TRUE" } else { "FALSE" }.to_string())
    } else if pred_parts.len() == 1 {
        Ok(pred_parts.pop().unwrap())
    } else if negated {
        Ok(format!("({})", pred_parts.join(" AND ")))
    } else {
        Ok(format!("({})", pred_parts.join(" OR ")))
    }
}

struct ResolvedJoinKey {
    l_col: String,
    r_col: String,
    l_has: bool,
    r_has: bool,
    l_ty: SqlValType,
    r_ty: SqlValType,
    l_is_arr: bool,
    r_is_arr: bool,
}

/// Compile a `Command::Join` stage into CTEs supporting `inner`/`left`/`outer`, `max=0|1|N`,
/// `maxout=Some(n)|None` (unbounded), `overwrite=true|false`, empty/NULL key non-matching,
/// multi-hash array-leaf join keys with `(lrid, rrid)` deduplication, and downstream chaining.
#[allow(clippy::too_many_arguments)]
fn compile_join_cte(
    lhs_st: &mut SqlCompileState,
    lhs_rel: &str,
    lhs_has_prior_order: bool,
    rhs: &CompiledSubBranch,
    join_type: JoinType,
    fields: &[String],
    max: usize,
    overwrite: bool,
    maxout: Option<usize>,
    cte_prefix: &str,
    ctes: &mut Vec<String>,
) -> Result<String, String> {
    if fields.is_empty() {
        return Err("`join` requires at least one join key field".to_string());
    }

    // 1. Resolve per-side join key columns (deduplicating identical `(l_col, r_col)` pairs).
    let mut keys: Vec<ResolvedJoinKey> = Vec::with_capacity(fields.len());
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    for f in fields {
        let l_col = lhs_st.resolve_col(f);
        let r_col = rhs.st.resolve_col(f);
        if !seen_pairs.insert((l_col.clone(), r_col.clone())) {
            continue;
        }
        let l_has = lhs_st.has_col(&l_col);
        let r_has = rhs.st.has_col(&r_col);
        let l_ty = lhs_st.col_type(&l_col);
        let r_ty = rhs.st.col_type(&r_col);
        let l_is_arr = l_has && (lhs_st.array_leaf_cols.contains(&l_col) || l_ty == SqlValType::List);
        let r_is_arr = r_has && (rhs.st.array_leaf_cols.contains(&r_col) || r_ty == SqlValType::List);
        keys.push(ResolvedJoinKey {
            l_col,
            r_col,
            l_has,
            r_has,
            l_ty,
            r_ty,
            l_is_arr,
            r_is_arr,
        });
    }

    let any_lhs_arr = keys.iter().any(|k| k.l_is_arr);
    let any_rhs_arr = keys.iter().any(|k| k.r_is_arr);
    let use_array_path = any_lhs_arr || any_rhs_arr;

    // 2. Compute output column projection & mutate `lhs_st` cleanly for downstream stages.
    let same_name_key_set: HashSet<&str> = keys
        .iter()
        .filter(|k| lhs_st.logical_name(&k.l_col) == rhs.st.logical_name(&k.r_col))
        .map(|k| k.l_col.as_str())
        .collect();
    let lhs_has_id = lhs_st.has_col("_id");
    let preserve_rhs_id = rhs.explicit_id_projection || !lhs_has_id;
    let rhs_visible_cols: Vec<String> = rhs
        .st
        .cur_cols
        .iter()
        .filter(|c| !is_stripped_rhs_internal_col(c, preserve_rhs_id))
        .cloned()
        .collect();
    let rhs_by_logical: HashMap<String, String> = rhs_visible_cols
        .iter()
        .map(|rc| (rhs.st.logical_name(rc).to_string(), rc.clone()))
        .collect();
    let lhs_orig_cols: Vec<String> = lhs_st
        .cur_cols
        .iter()
        .filter(|c| !c.starts_with("__nano_"))
        .cloned()
        .collect();

    let mut proj_exprs: Vec<String> = Vec::with_capacity(lhs_orig_cols.len() + rhs_visible_cols.len());
    let mut next_cols: Vec<String> = Vec::with_capacity(lhs_orig_cols.len() + rhs_visible_cols.len());
    let mut next_types: HashMap<String, SqlValType> = HashMap::new();
    let mut next_array_leaves: HashSet<String> = HashSet::new();
    let mut next_epoch_ms: HashSet<String> = HashSet::new();
    let mut consumed_rhs_cols: HashSet<String> = HashSet::new();
    let mut used_out_lower: HashSet<String> =
        HashSet::with_capacity(lhs_orig_cols.len() + rhs_visible_cols.len());

    // 2a. LHS columns (coalescing colliding RHS columns according to `overwrite`, and coalescing
    // `_id` envelope metadata for unmatched `Outer` RHS rows).
    for c in &lhs_orig_cols {
        let q = quote_ident(c);
        let l_ty = lhs_st.col_type(c);
        let l_arr_leaf = lhs_st.array_leaf_cols.contains(c);
        used_out_lower.insert(c.to_ascii_lowercase());
        if c == "_id" {
            if preserve_rhs_id && rhs.st.has_col("_id") {
                consumed_rhs_cols.insert("_id".to_string());
            }
            let r_has_id = rhs.st.has_col("_id");
            let coalesce_rhs = r_has_id
                && (join_type == JoinType::Outer || (rhs.explicit_id_projection && overwrite));
            let expr = if coalesce_rhs {
                let r_ty = rhs.st.col_type("_id");
                let r_arr_leaf = rhs.st.array_leaf_cols.contains("_id");
                let l_id_expr =
                    coerce_join_col_expr(format!("l.{q}"), l_ty, SqlValType::Str, l_arr_leaf);
                let r_id_expr =
                    coerce_join_col_expr(format!("r.{q}"), r_ty, SqlValType::Str, r_arr_leaf);
                if join_type == JoinType::Outer {
                    if use_array_path {
                        format!(
                            "(CASE WHEN l.\"__nano_lrid\" IS NOT NULL THEN ({l_id_expr}) ELSE ({r_id_expr}) END) AS {q}"
                        )
                    } else {
                        format!(
                            "(CASE WHEN l.{q} IS NOT NULL THEN ({l_id_expr}) ELSE ({r_id_expr}) END) AS {q}"
                        )
                    }
                } else {
                    format!("COALESCE(NULLIF(({r_id_expr}), ''), ({l_id_expr})) AS {q}")
                }
            } else {
                format!("l.{q} AS {q}")
            };
            proj_exprs.push(expr);
            next_cols.push(c.clone());
            next_types.insert(
                c.clone(),
                if coalesce_rhs { SqlValType::Str } else { l_ty },
            );
            continue;
        }
        let l_logical = lhs_st.logical_name(c);
        let Some(r_col) = rhs_by_logical.get(l_logical) else {
            proj_exprs.push(format!("l.{q} AS {q}"));
            next_cols.push(c.clone());
            next_types.insert(c.clone(), l_ty);
            if l_arr_leaf {
                next_array_leaves.insert(c.clone());
            }
            if lhs_st.epoch_ms_cols.contains(c) {
                next_epoch_ms.insert(c.clone());
            }
            continue;
        };
        consumed_rhs_cols.insert(r_col.clone());

        // Column exists on BOTH LHS and RHS (matched by logical OCSF field name).
        let rq = quote_ident(r_col);
        let r_ty = rhs.st.col_type(r_col);
        let r_arr_leaf = rhs.st.array_leaf_cols.contains(r_col);
        let unified_ty = merge_types(&[l_ty, r_ty]);

        if same_name_key_set.contains(c.as_str()) && join_type != JoinType::Outer {
            // For `Inner`/`Left` join keys sharing the same name, keep LHS verbatim so a multi-hash
            // LHS array leaf is not overwritten by a single-hash RHS string.
            proj_exprs.push(format!("l.{q} AS {q}"));
            next_cols.push(c.clone());
            next_types.insert(c.clone(), l_ty);
            if l_arr_leaf {
                next_array_leaves.insert(c.clone());
            }
            continue;
        }

        let l_expr = coerce_join_col_expr(format!("l.{q}"), l_ty, unified_ty, l_arr_leaf);
        let r_expr = coerce_join_col_expr(format!("r.{rq}"), r_ty, unified_ty, r_arr_leaf);

        let prefer_rhs = overwrite && !same_name_key_set.contains(c.as_str());
        let merged_expr = match unified_ty {
            SqlValType::Str => {
                if prefer_rhs {
                    format!("COALESCE(NULLIF(({r_expr}), ''), ({l_expr})) AS {q}")
                } else {
                    format!("COALESCE(NULLIF(({l_expr}), ''), ({r_expr})) AS {q}")
                }
            }
            _ => {
                if prefer_rhs {
                    format!("COALESCE(({r_expr}), ({l_expr})) AS {q}")
                } else {
                    format!("COALESCE(({l_expr}), ({r_expr})) AS {q}")
                }
            }
        };

        proj_exprs.push(merged_expr);
        next_cols.push(c.clone());
        next_types.insert(c.clone(), unified_ty);
        if unified_ty == SqlValType::Str && (l_arr_leaf || r_arr_leaf) {
            next_array_leaves.insert(c.clone());
        }
        if lhs_st.epoch_ms_cols.contains(c) || rhs.st.epoch_ms_cols.contains(r_col) {
            next_epoch_ms.insert(c.clone());
        }
    }

    // 2b. RHS-only visible columns (appended in RHS column order, disambiguating ASCII
    // case-insensitive collisions with LHS columns so the join CTE never emits duplicate aliases).
    for c in &rhs_visible_cols {
        if consumed_rhs_cols.contains(c) {
            continue;
        }
        let r_logical = rhs.st.logical_name(c).to_string();
        let out_c = if used_out_lower.insert(r_logical.to_ascii_lowercase()) {
            r_logical.clone()
        } else {
            let mut suffix = 2usize;
            loop {
                let cand = format!("{r_logical}_{suffix}");
                if used_out_lower.insert(cand.to_ascii_lowercase()) {
                    break cand;
                }
                suffix += 1;
            }
        };
        if out_c != r_logical {
            lhs_st
                .logical_to_duckdb
                .insert(r_logical.clone(), out_c.clone());
            lhs_st.duckdb_to_logical.insert(out_c.clone(), r_logical);
        } else {
            lhs_st.logical_to_duckdb.remove(&r_logical);
        }
        let rq = quote_ident(c);
        let out_q = quote_ident(&out_c);
        proj_exprs.push(format!("r.{rq} AS {out_q}"));
        next_cols.push(out_c.clone());
        next_types.insert(out_c.clone(), rhs.st.col_type(c));
        if rhs.st.array_leaf_cols.contains(c) {
            next_array_leaves.insert(out_c.clone());
        }
        if rhs.st.epoch_ms_cols.contains(c) {
            next_epoch_ms.insert(out_c.clone());
        }
        if rhs.st.derived_fields.contains(c) {
            lhs_st.derived_fields.insert(out_c);
        }
    }

    // Capture whether LHS already carries an internal `__nano_left_ord` column before updating `lhs_st`.
    let lhs_already_has_ord = lhs_st.has_col("__nano_left_ord");
    if lhs_has_prior_order {
        next_cols.push("__nano_left_ord".to_string());
        next_types.insert("__nano_left_ord".to_string(), SqlValType::Int);
        if use_array_path {
            proj_exprs.push("l.\"__nano_lrid\" AS \"__nano_left_ord\"".to_string());
        } else {
            proj_exprs.push("l.\"__nano_left_ord\" AS \"__nano_left_ord\"".to_string());
        }
    }

    // Update LHS compile state for downstream stages.
    lhs_st.cur_cols = next_cols.clone();
    lhs_st.cur_types = next_types;
    lhs_st.array_leaf_cols = next_array_leaves;
    lhs_st.epoch_ms_cols = next_epoch_ms;

    // 3. Apply optional `maxout` on RHS (when `None`, completely unbounded — ZERO 10k cap!),
    //    using deterministic `event_time_ms DESC NULLS LAST` ordering when no explicit RHS sort exists.
    let rhs_has_ts = rhs.st.has_col("event_time_ms");
    let r_src = if let Some(cap) = maxout {
        let rmax_q = quote_ident(&format!("{cte_prefix}_rmax"));
        let maxout_order = if !rhs.has_prior_order && rhs_has_ts {
            " ORDER BY \"event_time_ms\" DESC NULLS LAST"
        } else {
            ""
        };
        ctes.push(format!(
            "{rmax_q} AS (SELECT * FROM {}{maxout_order} LIMIT {cap})",
            rhs.rel
        ));
        rmax_q
    } else {
        rhs.rel.clone()
    };

    let join_kw = match join_type {
        JoinType::Inner => "INNER JOIN",
        JoinType::Left => "LEFT JOIN",
        JoinType::Outer => "FULL OUTER JOIN",
    };

    let rhs_order_sql = if !rhs.has_prior_order && rhs_has_ts {
        "\"event_time_ms\" DESC NULLS LAST, \"__nano_rrid\" ASC".to_string()
    } else {
        "\"__nano_rrid\" ASC".to_string()
    };

    let rk_names: Vec<String> = (0..keys.len()).map(|i| format!("\"__nano_rk{i}\"")).collect();
    let rk_any_null_sql = rk_names
        .iter()
        .map(|k| format!("{k} IS NULL"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let rk_part_sql = rk_names.join(", ");

    // 4. FAST PATH: scalar join keys on BOTH sides (zero LATERAL unnest, zero LHS windowing!).
    if !use_array_path {
        let mut rk_selects = Vec::with_capacity(keys.len());
        let mut rk_where_non_null = Vec::with_capacity(keys.len());
        for (i, k) in keys.iter().enumerate() {
            let expr = if k.r_has {
                let rq = quote_ident(&k.r_col);
                if k.r_ty == SqlValType::Str {
                    format!("NULLIF(_r.{rq}, '')")
                } else {
                    format!("NULLIF(CAST(_r.{rq} AS VARCHAR), '')")
                }
            } else {
                "CAST(NULL AS VARCHAR)".to_string()
            };
            rk_selects.push(format!("{expr} AS \"__nano_rk{i}\""));
            if join_type != JoinType::Outer {
                rk_where_non_null.push(format!("{expr} IS NOT NULL"));
            }
        }

        let where_clause = if rk_where_non_null.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", rk_where_non_null.join(" AND "))
        };

        let r_final_q = if max >= 1 {
            let rprep_q = quote_ident(&format!("{cte_prefix}_rprep"));
            let rcap_q = quote_ident(&format!("{cte_prefix}_r"));
            ctes.push(format!(
                "{rprep_q} AS (\
                   SELECT _r.*, {} \
                   FROM (SELECT *, ROW_NUMBER() OVER () AS \"__nano_rrid\" FROM {r_src}) AS _r\
                   {where_clause}\
                 )",
                rk_selects.join(", ")
            ));
            let qualify_pred = if join_type == JoinType::Outer {
                format!(
                    "({rk_any_null_sql}) OR ROW_NUMBER() OVER (PARTITION BY {rk_part_sql} ORDER BY {rhs_order_sql}) <= {max}"
                )
            } else {
                format!(
                    "ROW_NUMBER() OVER (PARTITION BY {rk_part_sql} ORDER BY {rhs_order_sql}) <= {max}"
                )
            };
            ctes.push(format!(
                "{rcap_q} AS (SELECT * FROM {rprep_q} QUALIFY {qualify_pred})"
            ));
            rcap_q
        } else {
            let rcap_q = quote_ident(&format!("{cte_prefix}_r"));
            ctes.push(format!(
                "{rcap_q} AS (SELECT _r.*, {} FROM {r_src} AS _r{where_clause})",
                rk_selects.join(", ")
            ));
            rcap_q
        };

        let on_clauses: Vec<String> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let l_norm = if k.l_has {
                    let lq = quote_ident(&k.l_col);
                    if k.l_ty == SqlValType::Str {
                        format!("NULLIF(l.{lq}, '')")
                    } else {
                        format!("NULLIF(CAST(l.{lq} AS VARCHAR), '')")
                    }
                } else {
                    "CAST(NULL AS VARCHAR)".to_string()
                };
                format!("{l_norm} = r.\"__nano_rk{i}\"")
            })
            .collect();

        let l_src = if lhs_has_prior_order && !lhs_already_has_ord {
            let lord_q = quote_ident(&format!("{cte_prefix}_lord"));
            ctes.push(format!(
                "{lord_q} AS (SELECT *, ROW_NUMBER() OVER () AS \"__nano_left_ord\" FROM {lhs_rel})"
            ));
            lord_q
        } else {
            lhs_rel.to_string()
        };
        let left_order_clause = if lhs_has_prior_order {
            " ORDER BY l.\"__nano_left_ord\" ASC NULLS LAST"
        } else {
            ""
        };

        return Ok(format!(
            "SELECT {} FROM {l_src} AS l {join_kw} {r_final_q} AS r ON {}{left_order_clause}",
            proj_exprs.join(", "),
            on_clauses.join(" AND ")
        ));
    }

    // 5. ARRAY-KEY PATH: one or both sides have array-leaf / `List` join keys.
    // 5a. Tag LHS with `__nano_lrid` and unnest any LHS array-valued join keys.
    let ltag_q = quote_ident(&format!("{cte_prefix}_ltag"));
    if lhs_already_has_ord {
        ctes.push(format!(
            "{ltag_q} AS (SELECT * EXCLUDE (\"__nano_left_ord\"), ROW_NUMBER() OVER (ORDER BY \"__nano_left_ord\" ASC NULLS LAST) AS \"__nano_lrid\" FROM {lhs_rel})"
        ));
    } else {
        ctes.push(format!(
            "{ltag_q} AS (SELECT *, ROW_NUMBER() OVER () AS \"__nano_lrid\" FROM {lhs_rel})"
        ));
    }

    let l_lat_join_kw = if join_type == JoinType::Inner {
        "INNER JOIN LATERAL"
    } else {
        "LEFT JOIN LATERAL"
    };
    let mut l_selects: Vec<String> = vec!["_l.*".to_string()];
    let mut l_laterals: Vec<String> = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        if k.l_is_arr {
            let list_sql = array_leaf_to_list_sql(
                &format!("_l.{}", quote_ident(&k.l_col)),
                k.l_ty,
                k.l_ty != SqlValType::List,
            );
            l_laterals.push(format!(
                "{l_lat_join_kw} (SELECT DISTINCT elem AS \"__nano_lk{i}\" FROM unnest({list_sql}) AS _lu{i}(elem)) AS _ll{i} ON TRUE"
            ));
            l_selects.push(format!("_ll{i}.\"__nano_lk{i}\""));
        } else {
            let l_norm = if k.l_has {
                let lq = quote_ident(&k.l_col);
                if k.l_ty == SqlValType::Str {
                    format!("NULLIF(_l.{lq}, '')")
                } else {
                    format!("NULLIF(CAST(_l.{lq} AS VARCHAR), '')")
                }
            } else {
                "CAST(NULL AS VARCHAR)".to_string()
            };
            l_selects.push(format!("{l_norm} AS \"__nano_lk{i}\""));
        }
    }
    let l_un_q = quote_ident(&format!("{cte_prefix}_l"));
    let l_lat_sql = if l_laterals.is_empty() {
        String::new()
    } else {
        format!(" {}", l_laterals.join(" "))
    };
    ctes.push(format!(
        "{l_un_q} AS (SELECT {} FROM {ltag_q} AS _l{l_lat_sql})",
        l_selects.join(", ")
    ));

    // 5b. Tag RHS with `__nano_rrid`, unnest any RHS array-valued join keys, evict empty keys
    // for `Inner`/`Left`, and apply per-key `max >= 1` cap (exempting NULL keys under `Outer`).
    let rtag_q = quote_ident(&format!("{cte_prefix}_rtag"));
    ctes.push(format!(
        "{rtag_q} AS (SELECT *, ROW_NUMBER() OVER () AS \"__nano_rrid\" FROM {r_src})"
    ));

    let r_lat_join_kw = if join_type == JoinType::Outer {
        "LEFT JOIN LATERAL"
    } else {
        "INNER JOIN LATERAL"
    };
    let mut r_selects: Vec<String> = vec!["_r.*".to_string()];
    let mut r_laterals: Vec<String> = Vec::new();
    let mut r_scalar_where: Vec<String> = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        if k.r_is_arr {
            let list_sql = array_leaf_to_list_sql(
                &format!("_r.{}", quote_ident(&k.r_col)),
                k.r_ty,
                k.r_ty != SqlValType::List,
            );
            r_laterals.push(format!(
                "{r_lat_join_kw} (SELECT DISTINCT elem AS \"__nano_rk{i}\" FROM unnest({list_sql}) AS _ru{i}(elem)) AS _rl{i} ON TRUE"
            ));
            r_selects.push(format!("_rl{i}.\"__nano_rk{i}\""));
        } else {
            let r_norm = if k.r_has {
                let rq = quote_ident(&k.r_col);
                if k.r_ty == SqlValType::Str {
                    format!("NULLIF(_r.{rq}, '')")
                } else {
                    format!("NULLIF(CAST(_r.{rq} AS VARCHAR), '')")
                }
            } else {
                "CAST(NULL AS VARCHAR)".to_string()
            };
            r_selects.push(format!("{r_norm} AS \"__nano_rk{i}\""));
            if join_type != JoinType::Outer {
                r_scalar_where.push(format!("{r_norm} IS NOT NULL"));
            }
        }
    }
    let r_lat_sql = if r_laterals.is_empty() {
        String::new()
    } else {
        format!(" {}", r_laterals.join(" "))
    };
    let r_where_sql = if r_scalar_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", r_scalar_where.join(" AND "))
    };

    let r_un_q = quote_ident(&format!("{cte_prefix}_run"));
    ctes.push(format!(
        "{r_un_q} AS (SELECT {} FROM {rtag_q} AS _r{r_lat_sql}{r_where_sql})",
        r_selects.join(", ")
    ));

    let r_final_q = if max >= 1 {
        let rcap_q = quote_ident(&format!("{cte_prefix}_r"));
        let qualify_pred = if join_type == JoinType::Outer {
            format!(
                "({rk_any_null_sql}) OR ROW_NUMBER() OVER (PARTITION BY {rk_part_sql} ORDER BY {rhs_order_sql}) <= {max}"
            )
        } else {
            format!(
                "ROW_NUMBER() OVER (PARTITION BY {rk_part_sql} ORDER BY {rhs_order_sql}) <= {max}"
            )
        };
        ctes.push(format!(
            "{rcap_q} AS (SELECT * FROM {r_un_q} QUALIFY {qualify_pred})"
        ));
        rcap_q
    } else {
        r_un_q
    };

    // 5c. Perform the join carrying `(__nano_lrid, __nano_rrid[, __nano_r_ts])` alongside projected
    // output columns, then deduplicate `(lrid, rrid)`, suppress spurious null-RHS / null-LHS rows
    // on matched rows, collapse unmatched array rows to 1 per row ID, and enforce `max >= 1` per
    // `__nano_lrid`.
    let on_clauses: Vec<String> = (0..keys.len())
        .map(|i| format!("l.\"__nano_lk{i}\" = r.\"__nano_rk{i}\""))
        .collect();
    let carry_r_ts = max >= 1 && !rhs.has_prior_order && rhs_has_ts;
    let mut raw_selects = Vec::with_capacity(proj_exprs.len() + 3);
    raw_selects.push("l.\"__nano_lrid\" AS \"__nano_lrid\"".to_string());
    raw_selects.push("r.\"__nano_rrid\" AS \"__nano_rrid\"".to_string());
    if carry_r_ts {
        raw_selects.push("r.\"event_time_ms\" AS \"__nano_r_ts\"".to_string());
    }
    raw_selects.extend(proj_exprs);

    let raw_q = quote_ident(&format!("{cte_prefix}_raw"));
    ctes.push(format!(
        "{raw_q} AS (SELECT {} FROM {l_un_q} AS l {join_kw} {r_final_q} AS r ON {})",
        raw_selects.join(", "),
        on_clauses.join(" AND ")
    ));

    let dedup_q = quote_ident(&format!("{cte_prefix}_dedup"));
    ctes.push(format!(
        "{dedup_q} AS (\
           SELECT * FROM {raw_q} \
           QUALIFY (\
             CASE \
               WHEN \"__nano_lrid\" IS NOT NULL AND \"__nano_rrid\" IS NOT NULL THEN \
                 ROW_NUMBER() OVER (PARTITION BY \"__nano_lrid\", \"__nano_rrid\" ORDER BY \"__nano_rrid\" ASC) = 1 \
               WHEN \"__nano_lrid\" IS NOT NULL AND \"__nano_rrid\" IS NULL THEN \
                 BOOL_AND(\"__nano_rrid\" IS NULL) OVER (PARTITION BY \"__nano_lrid\") \
                 AND ROW_NUMBER() OVER (PARTITION BY \"__nano_lrid\" ORDER BY \"__nano_rrid\" NULLS FIRST) = 1 \
               ELSE \
                 BOOL_AND(\"__nano_lrid\" IS NULL) OVER (PARTITION BY \"__nano_rrid\") \
                 AND ROW_NUMBER() OVER (PARTITION BY \"__nano_rrid\" ORDER BY \"__nano_lrid\" NULLS FIRST) = 1 \
             END\
           )\
         )"
    ));

    let final_out_cols = next_cols
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");

    let left_order_clause = if lhs_has_prior_order {
        " ORDER BY \"__nano_left_ord\" ASC NULLS LAST"
    } else {
        ""
    };

    if max >= 1 {
        let per_lrid_order = if carry_r_ts {
            "\"__nano_r_ts\" DESC NULLS LAST, \"__nano_rrid\" ASC"
        } else {
            "\"__nano_rrid\" ASC"
        };
        Ok(format!(
            "SELECT {final_out_cols} FROM {dedup_q} \
             QUALIFY \"__nano_lrid\" IS NULL \
                  OR \"__nano_rrid\" IS NULL \
                  OR ROW_NUMBER() OVER (PARTITION BY \"__nano_lrid\" ORDER BY {per_lrid_order}) <= {max}{left_order_clause}"
        ))
    } else {
        Ok(format!(
            "SELECT {final_out_cols} FROM {dedup_q}{left_order_clause}"
        ))
    }
}

// ============================================================================
// Pull-Triggered Multi-Branch Execution Engine
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchRole {
    Lhs,
    Join,
    InSubsearch,
}

struct PreparedBranch {
    branch_id: usize,
    role: BranchRole,
    maxout_cap: Option<usize>,
    compiled_filter: CiCompiledFilter,
    select_all_fields: bool,
    wide_logical_cols: Vec<String>,
    wide_col_specs: Vec<ScanColSpec>,
    pass1_col_specs: Vec<ScanColSpec>,
    pass1_needs_all_text: bool,
    cold_needed_cols: BTreeSet<String>,
    array_leaf_cols: HashSet<String>,
    logical_to_duckdb: HashMap<String, String>,
    duckdb_to_logical: HashMap<String, String>,
    schema: Arc<Schema>,
    input_cols: Vec<String>,
    input_types: HashMap<String, DataType>,
    normal_cold_to_stream: Vec<ColdSegmentRef>,
    restricted_2004_buf: Vec<(Value, String, i64, u32, String)>,
    initial_cold_stats: ColdQueryStats,
    initial_rows_scanned: usize,
    use_two_pass: bool,
}

fn segment_has_logical_column(seg: &SegmentReader, col: &str) -> bool {
    if matches!(
        col,
        "_id" | "id" | "event_time_ms" | "ingest_time_ms" | "class_uid" | "source_type"
    ) {
        return true;
    }
    if seg.scalar_columns().iter().any(|c| c == col) {
        return true;
    }
    let norm = normalize_array_path(col);
    if seg.array_paths().iter().any(|a| a == norm) {
        return true;
    }
    for s_dir in &seg.footer().stripes {
        if s_dir.columns.contains_key(col) || resolve_array_leaf_in_stripe(col, s_dir).is_some() {
            return true;
        }
        if col.starts_with("unmapped.") && s_dir.columns.contains_key(UNMAPPED_TAIL_COLUMN) {
            return true;
        }
    }
    false
}

/// Partition LHS required columns into columns needed BEFORE/AT the first `Command::Join` vs
/// columns referenced ONLY AFTER the first `Command::Join` so LHS never invents phantom
/// `Utf8("")` columns for typed RHS-only fields (like `process.pid` or `stats count`).
fn collect_lhs_pre_join_columns(
    scan_filter: &FilterExpr,
    stages: &[Command],
    class_uid_hint: Option<u32>,
) -> BTreeSet<String> {
    let mut pre = BTreeSet::new();
    let mut derived = BTreeSet::new();
    let mut dummy_text = false;
    let mut dummy_narrow = false;

    if let Ok(cf) = CiCompiledFilter::compile(scan_filter) {
        pre.extend(cf.referenced_scalar_fields());
    }
    for cmd in stages {
        collect_cmd_input_cols(
            cmd,
            class_uid_hint,
            &mut derived,
            &mut pre,
            &mut dummy_text,
            &mut dummy_narrow,
        );
        if matches!(cmd, Command::Join { .. }) {
            break;
        }
    }
    pre
}

/// Map DuckDB OOM / NVMe temp-spill failures on multi-branch joins/subsearches to an actionable
/// remediation hint.
fn map_multi_branch_duckdb_error(err: &anyhow::Error, cancelled: bool) -> String {
    if cancelled {
        return "Query cancelled or timed out".to_string();
    }
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("out of memory")
        || lower.contains("could not allocate")
        || lower.contains("temp_directory")
        || lower.contains("max_temp_directory_size")
        || lower.contains("maximum temp directory size")
        || lower.contains("failed to write")
        || lower.contains("no space left")
        || lower.contains("buffer manager")
    {
        format!(
            "Gear-2 DuckDB multi-branch join/subsearch exceeded memory or NVMe temp spill budget: \
             {raw}. Try setting `max=1` on `| join`, pre-aggregating the subsearch with \
             `| stats` or `| dedup`, or narrowing the time window."
        )
    } else {
        format!("Gear-2 DuckDB multi-branch SQL execution error: {raw}")
    }
}

/// Execute a multi-branch Gear-2 DuckDB SQL plan (`| join [...]` and/or `IN [...]` subsearches)
/// using pull-triggered scoped OS producer threads, zero `10k`/`50k` caps, and NVMe spill.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_duckdb_pushdown_multi_branch(
    branches: &[DuckDbBranchInput<'_>],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
) -> Result<DuckDbPushdownResult, String> {
    check_cancel(cancel)?;
    if branches.is_empty() {
        return Err("execute_duckdb_pushdown_multi_branch requires at least LHS branch 0".to_string());
    }
    if branches.len() > MAX_DUCKDB_SUBSEARCH_BRANCHES + 1 {
        return Err(format!(
            "Multi-branch DuckDB pushdown supports at most {MAX_DUCKDB_SUBSEARCH_BRANCHES} \
             subsearch branches (got {})",
            branches.len() - 1
        ));
    }
    for (idx, b) in branches.iter().enumerate() {
        if b.branch_id != idx {
            return Err(format!(
                "DuckDbBranchInput branch_id mismatch at index {idx}: got {}",
                b.branch_id
            ));
        }
        if let Some(seg_ref) = b.cold_segments.iter().find(|c| c.is_native_seg()) {
            return Err(format!(
                "native .seg cold segment {:?} ({}) cannot be read by DuckDB Parquet pushdown; \
                 route native cold .seg segments through Gear-1 SegmentReader instead",
                seg_ref.segment_id, seg_ref.object_key
            ));
        }
    }

    let subsearch_specs = extract_duckdb_subsearch_branches(branches[0].stages)?;
    if subsearch_specs.len() + 1 != branches.len() {
        return Err(format!(
            "Multi-branch DuckDB input count mismatch: LHS stages contain {} subsearch branches \
             but {} branch inputs (including LHS) were provided",
            subsearch_specs.len(),
            branches.len()
        ));
    }

    let lhs_has_join = branches[0]
        .stages
        .iter()
        .any(|c| matches!(c, Command::Join { .. }));
    let lhs_pre_join_cols = if lhs_has_join {
        collect_lhs_pre_join_columns(
            branches[0].scan_filter,
            branches[0].stages,
            branches[0].class_uid_hint,
        )
    } else {
        BTreeSet::new()
    };

    // ------------------------------------------------------------------------
    // Step 1: Prepare every branch (column collection + cold Parquet schema probing
    //         BEFORE acquiring `_duck_permit` — ZERO gate deadlock!).
    // ------------------------------------------------------------------------
    let mut prepared: Vec<PreparedBranch> = Vec::with_capacity(branches.len());

    for b in branches {
        check_cancel(cancel)?;
        let compiled_filter = CiCompiledFilter::compile(b.scan_filter)
            .map_err(|e| format!("branch {} filter compile error: {e}", b.branch_id))?;
        let (mut required_cols, mut select_all_fields, needs_all_text) =
            collect_required_columns_for_duckdb(
                b.scan_filter,
                b.stages,
                b.class_uid_hint,
                b.is_raw_output,
            );

        let role: BranchRole;
        let mut maxout_cap: Option<usize> = None;
        let mut candidate_extra_cols: Option<BTreeSet<String>> = None;

        if b.branch_id == 0 {
            role = BranchRole::Lhs;
            if let Some(ref ov) = b.required_cols_override {
                if select_all_fields {
                    select_all_fields = false;
                    required_cols.extend(ov.iter().cloned());
                }
            }
        } else {
            let spec = &subsearch_specs[b.branch_id - 1];
            match &spec.kind {
                SubsearchBranchKind::InSubsearch {
                    outer_field,
                    return_field,
                    ..
                } => {
                    role = BranchRole::InSubsearch;
                    // Minimal key-only scan on `IN [...]` branches!
                    let had_own_narrowing = !select_all_fields && b.is_raw_output;
                    select_all_fields = false;
                    if let Some(ref ov) = b.required_cols_override {
                        required_cols.extend(ov.iter().cloned());
                    }
                    if !had_own_narrowing {
                        // Also add target key field when RHS didn't project via `table`/`fields`/`stats`.
                        let rhs_has_narrowing = b.stages.iter().any(|c| {
                            matches!(
                                c,
                                Command::Stats { .. }
                                    | Command::Chart { .. }
                                    | Command::Timechart { .. }
                                    | Command::Top { .. }
                                    | Command::Rare { .. }
                                    | Command::Fields { keep: true, .. }
                            ) || matches!(c, Command::Table { fields } if !(fields.len() == 1 && fields[0].name == "*"))
                        });
                        if !rhs_has_narrowing {
                            let target = return_field.as_deref().unwrap_or(outer_field.as_str());
                            for cand in udm_filter_candidate_fields(target, b.class_uid_hint) {
                                required_cols.insert(cand.into_owned());
                            }
                            required_cols.insert(
                                map_udm_to_ocsf_field_for_class(target, b.class_uid_hint)
                                    .into_owned(),
                            );
                        }
                    }
                }
                SubsearchBranchKind::Join {
                    join_fields,
                    downstream_whitelist,
                    maxout,
                } => {
                    role = BranchRole::Join;
                    maxout_cap = *maxout;
                    if maxout.is_some() {
                        // Ensure deterministic `ORDER BY event_time_ms DESC` is available for `maxout=N`.
                        required_cols.insert("event_time_ms".to_string());
                    }
                    let rhs_has_narrowing = b.stages.iter().any(|c| {
                        matches!(
                            c,
                            Command::Stats { .. }
                                | Command::Chart { .. }
                                | Command::Timechart { .. }
                                | Command::Top { .. }
                                | Command::Rare { .. }
                                | Command::Fields { keep: true, .. }
                        ) || matches!(c, Command::Table { fields } if !(fields.len() == 1 && fields[0].name == "*"))
                    });
                    // Collect fields explicitly produced by RHS stages (rename/eval/stats) so we
                    // don't request a renamed join key as a raw physical column if it doesn't exist.
                    let mut rhs_derived = BTreeSet::new();
                    let mut dummy_c = BTreeSet::new();
                    let mut dummy_t = false;
                    let mut dummy_n = false;
                    for cmd in b.stages {
                        collect_cmd_input_cols(
                            cmd,
                            b.class_uid_hint,
                            &mut rhs_derived,
                            &mut dummy_c,
                            &mut dummy_t,
                            &mut dummy_n,
                        );
                    }
                    if !rhs_has_narrowing {
                        for jf in join_fields {
                            let t = jf.trim();
                            if !t.is_empty() && !rhs_derived.contains(t) {
                                for cand in udm_filter_candidate_fields(t, b.class_uid_hint) {
                                    required_cols.insert(cand.into_owned());
                                }
                                required_cols.insert(
                                    map_udm_to_ocsf_field_for_class(t, b.class_uid_hint)
                                        .into_owned(),
                                );
                            }
                        }
                    }
                    if select_all_fields {
                        if let Some(ref ov) = b.required_cols_override {
                            select_all_fields = false;
                            candidate_extra_cols = Some(ov.clone());
                        } else if let Some(ref wl) = downstream_whitelist {
                            select_all_fields = false;
                            candidate_extra_cols = Some(wl.clone());
                        }
                    }
                }
            }
        }

        // Expand `select_all_fields` (or filtered `candidate_extra_cols`) from hot segments.
        if select_all_fields {
            for base_col in ["_id", "event_time_ms", "class_uid", "source_type"] {
                required_cols.insert(base_col.to_string());
            }
            for seg in b.segments {
                let masked_visible_cols = b
                    .rbac
                    .segment_row_mask(
                        &seg.meta().segment_id,
                        seg.file_len(),
                        seg.expected_sha256(),
                    )
                    .map(|m| {
                        m.visible_columns
                            .as_ref()
                            .map(|c| c.as_ref().clone())
                            .unwrap_or_else(|| seg.compute_visible_columns_for_row_mask(m))
                    });
                for c in seg.scalar_columns() {
                    if !is_internal_envelope_disk_col(c)
                        && masked_visible_cols
                            .as_ref()
                            .is_none_or(|vis| vis.contains(c.as_str()))
                    {
                        required_cols.insert(c.clone());
                    }
                }
                for arr_path in seg.array_paths() {
                    if !arr_path.is_empty()
                        && masked_visible_cols
                            .as_ref()
                            .is_none_or(|vis| vis.contains(arr_path.as_str()))
                    {
                        required_cols.insert(arr_path.clone());
                    }
                }
            }
        } else if let Some(ref wl) = candidate_extra_cols {
            for cand in wl {
                let mapped = map_udm_to_ocsf_field_for_class(cand, b.class_uid_hint).into_owned();
                for name in [cand.as_str(), mapped.as_str()] {
                    if !is_internal_envelope_disk_col(name)
                        && b.segments.iter().any(|s| segment_has_logical_column(s, name))
                    {
                        required_cols.insert(name.to_string());
                    }
                }
            }
        }

        // Partition & probe cold Parquet segments BEFORE acquiring `_duck_permit`.
        let mut initial_rows_scanned = 0usize;
        let mut initial_cold_stats = ColdQueryStats::default();
        let mut normal_cold_to_stream: Vec<ColdSegmentRef> = Vec::new();
        let mut cold_types: HashMap<String, DataType> = HashMap::new();
        let mut restricted_2004_buf: Vec<(Value, String, i64, u32, String)> = Vec::new();

        if !b.cold_segments.is_empty() {
            let (surviving_cold, pruned_stats) = prune_cold_segments(
                b.cold_segments,
                b.class_uid_hint,
                b.time_range,
                b.rbac,
            );
            initial_cold_stats = pruned_stats;
            if !surviving_cold.is_empty() {
                if let (Some(cstore), Some(cdir)) = (cold_store, cold_cache_dir) {
                    let mut normal_cold: Vec<ColdSegmentRef> = Vec::new();
                    let mut restricted_2004_cold: Vec<ColdSegmentRef> = Vec::new();
                    for cref in surviving_cold {
                        if cref.class_uid == 2004 {
                            if scope.signals_denied()
                                && !cref.source_type_names.is_empty()
                                && cref.source_type_names.values().all(|n| {
                                    is_detection_finding_source_name(&n.trim().to_ascii_lowercase())
                                })
                            {
                                continue;
                            }
                            if scope.signals_denied() || scope.is_restricted() {
                                restricted_2004_cold.push(cref.clone());
                                continue;
                            }
                        }
                        normal_cold.push(cref.clone());
                    }

                    if !normal_cold.is_empty() {
                        let probe_needed: BTreeSet<String> = if let Some(ref wl) = candidate_extra_cols {
                            required_cols.union(wl).cloned().collect()
                        } else {
                            required_cols.clone()
                        };
                        let (probed_types, extra_cols) = probe_cold_parquet_schema(
                            b.scan_filter,
                            &normal_cold,
                            cstore,
                            cdir,
                            b.rbac,
                            &duckdb_cfg,
                            lane,
                            b.time_range.0,
                            b.time_range.1,
                            b.class_uid_hint,
                            select_all_fields,
                            needs_all_text,
                            &probe_needed,
                            cancel,
                        )?;
                        if select_all_fields {
                            required_cols.extend(extra_cols);
                        } else if let Some(ref wl) = candidate_extra_cols {
                            for cand in wl {
                                let mapped =
                                    map_udm_to_ocsf_field_for_class(cand, b.class_uid_hint)
                                        .into_owned();
                                for name in [cand.as_str(), mapped.as_str()] {
                                    if probed_types.contains_key(name) {
                                        required_cols.insert(name.to_string());
                                    }
                                }
                            }
                        }
                        cold_types = probed_types;
                        normal_cold_to_stream = normal_cold;
                    }

                    if !restricted_2004_cold.is_empty() {
                        restricted_2004_buf = collect_restricted_2004_cold_rows(
                            &restricted_2004_cold,
                            cstore,
                            cdir,
                            &compiled_filter,
                            b.scan_filter,
                            b.rbac,
                            scope,
                            b.time_range.0,
                            b.time_range.1,
                            select_all_fields,
                            &mut required_cols,
                            &mut initial_cold_stats,
                            &mut initial_rows_scanned,
                            cancel,
                        )?;
                    }
                }
            }
        }

        // Prune LHS post-join-only columns that do NOT exist in ANY LHS hot segment or cold schema
        // so LHS never streams phantom `Utf8("")` columns that would coerce typed RHS outputs
        // (e.g. `process.pid` or RHS `stats count`).
        if b.branch_id == 0 && lhs_has_join && !select_all_fields {
            let has_any_lhs_source = !b.segments.is_empty()
                || !normal_cold_to_stream.is_empty()
                || !restricted_2004_buf.is_empty();
            if has_any_lhs_source {
                required_cols.retain(|c| {
                    lhs_pre_join_cols.contains(c)
                        || b.segments.iter().any(|s| segment_has_logical_column(s, c))
                        || cold_types.contains_key(c)
                        || restricted_2004_buf
                            .iter()
                            .any(|(doc, _, _, _, _)| doc.get(c).is_some())
                });
            }
        }

        if required_cols.is_empty() {
            required_cols.insert("event_time_ms".to_string());
        }

        // Enforce per-branch cross-tenant `SELECT *` schema width cap.
        check_cross_tenant_select_all_width(
            select_all_fields,
            b.rbac.tenant_id.is_none(),
            required_cols.len(),
        )?;

        // Two-Pass `_row_addr` Late Materialization on LHS (`branch_id == 0`) when eligible
        // (automatically enabled for wide hot-only `IN [subsearch]` and disabled for `Join`!).
        let has_cold_rows = !normal_cold_to_stream.is_empty() || !restricted_2004_buf.is_empty();
        let (narrow_late_mat_cols, stage_needs_all_text) =
            if b.branch_id == 0 && select_all_fields && !has_cold_rows {
                collect_narrow_late_mat_columns(
                    b.scan_filter,
                    b.stages,
                    b.class_uid_hint,
                    &required_cols,
                )
            } else {
                (BTreeSet::new(), needs_all_text)
            };
        let use_two_pass = b.branch_id == 0
            && is_late_materialization_eligible(
                LateMatMode::Auto,
                select_all_fields,
                b.is_raw_output,
                b.stages,
                b.segments,
                has_cold_rows,
                &required_cols,
                &narrow_late_mat_cols,
                result_limit,
            );

        let cold_needed_cols = required_cols.clone();
        let wide_logical_cols: Vec<String> = required_cols.into_iter().collect();
        let wide_col_specs = infer_column_specs(
            b.segments,
            &wide_logical_cols,
            (!cold_types.is_empty()).then_some(&cold_types),
        );

        let (mut pass1_col_specs, pass1_needs_all_text) = if use_two_pass {
            let mut p1_cols: Vec<String> = Vec::with_capacity(narrow_late_mat_cols.len() + 1);
            p1_cols.push(ROW_ADDR_COL.to_string());
            p1_cols.extend(narrow_late_mat_cols);
            (
                infer_column_specs(b.segments, &p1_cols, None),
                stage_needs_all_text,
            )
        } else {
            (wide_col_specs.clone(), needs_all_text)
        };

        let (schema, logical_to_duckdb, duckdb_to_logical) =
            finalize_scan_col_specs_and_schema(&mut pass1_col_specs, pass1_needs_all_text);
        let array_leaf_cols: HashSet<String> = pass1_col_specs
            .iter()
            .filter(|s| s.is_array_leaf)
            .map(|s| s.duckdb_name.clone())
            .collect();
        let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        let input_types: HashMap<String, DataType> = schema
            .fields()
            .iter()
            .map(|f| (f.name().clone(), f.data_type().clone()))
            .collect();

        prepared.push(PreparedBranch {
            branch_id: b.branch_id,
            role,
            maxout_cap,
            compiled_filter,
            select_all_fields,
            wide_logical_cols,
            wide_col_specs,
            pass1_col_specs,
            pass1_needs_all_text,
            cold_needed_cols,
            array_leaf_cols,
            logical_to_duckdb,
            duckdb_to_logical,
            schema,
            input_cols,
            input_types,
            normal_cold_to_stream,
            restricted_2004_buf,
            initial_cold_stats,
            initial_rows_scanned,
            use_two_pass,
        });
    }

    // Enforce combined cross-tenant `SELECT *` output width across LHS + all `Join` branches!
    let any_join_select_all = prepared
        .iter()
        .any(|p| p.select_all_fields && matches!(p.role, BranchRole::Lhs | BranchRole::Join));
    if any_join_select_all {
        let mut combined_cols: BTreeSet<&str> = BTreeSet::new();
        for p in &prepared {
            if matches!(p.role, BranchRole::Lhs | BranchRole::Join) {
                for c in &p.wide_logical_cols {
                    combined_cols.insert(c.as_str());
                }
            }
        }
        check_cross_tenant_select_all_width(
            true,
            branches[0].rbac.tenant_id.is_none(),
            combined_cols.len(),
        )?;
    }

    let duckdb_input_cols: usize = prepared.iter().map(|p| p.schema.fields().len()).sum();

    // ------------------------------------------------------------------------
    // Step 2: Acquire single DuckDB concurrency permit & split memory_limit
    //         across outer executor + concurrent cold Parquet slices.
    // ------------------------------------------------------------------------
    check_cancel(cancel)?;
    let _duck_permit =
        acquire_duckdb_gate_with_cancel(lane, cancel, branches[0].rbac.tenant_id.as_deref())?;

    let cold_branches = prepared
        .iter()
        .filter(|p| !p.normal_cold_to_stream.is_empty())
        .count();
    let cold_slice_gate: Option<&Arc<DuckDbConcurrencyGate>> = None;
    let (outer_duckdb_cfg, cold_stream_duckdb_cfg) = if cold_branches == 0 {
        (duckdb_cfg.clone(), duckdb_cfg)
    } else {
        let (outer_mem, cold_total_mem) = split_duckdb_memory_limit(&duckdb_cfg.memory_limit);
        let cold_total_mib =
            nano_spool::sizing::parse_human_memory_mib(&cold_total_mem).unwrap_or(128);
        let divisor = (cold_branches.min(2) as u64).max(1);
        let per_cold_mib = (cold_total_mib / divisor).max(64);
        let mut outer_cfg = duckdb_cfg.clone();
        outer_cfg.memory_limit = outer_mem;
        let mut cold_cfg = duckdb_cfg;
        cold_cfg.memory_limit = nano_spool::sizing::format_duckdb_memory_limit(per_cold_mib);
        (outer_cfg, cold_cfg)
    };
    check_cancel(cancel)?;

    let effective_byte_budget = gear2_max_result_bytes();
    let mut pooled_exec = lane
        .duckdb_pool()
        .acquire_stream(outer_duckdb_cfg)
        .map_err(|e| format!("failed acquiring pooled Gear-2 DuckDB executor: {e}"))?;
    let probe_limit = result_limit.saturating_add(1);
    pooled_exec.executor_mut().set_result_limit(probe_limit);
    pooled_exec
        .executor_mut()
        .set_result_byte_cap(effective_byte_budget);
    let _ = pooled_exec.executor().take_result_bytes_capped();
    let _interrupt_scope = PooledInterruptScope::register(cancel, &pooled_exec)?;
    let executor = pooled_exec.executor();

    // ------------------------------------------------------------------------
    // Step 3: Spawn one pull-triggered scoped OS producer thread per branch
    //         (NEVER on Rayon `QUERY_CPU_POOL`!). Each producer blocks on
    //         `first_pull` BEFORE decoding its first hot stripe or opening
    //         any `cold_parquet_pool` slice -> 100% deadlock-free + minimal RAM!
    // ------------------------------------------------------------------------
    let mem_mib = nano_spool::sizing::effective_container_memory_mib();
    let stop_flag = AtomicBool::new(false);
    let telemetry_ref = telemetry.as_ref();

    let mut stream_inputs: Vec<DuckDbStreamInput> = Vec::with_capacity(prepared.len());
    let mut producers_meta: Vec<(
        std::sync::mpsc::SyncSender<Result<RecordBatch, String>>,
        Arc<(Mutex<bool>, Condvar)>,
    )> = Vec::with_capacity(prepared.len());
    let mut all_first_pulls: Vec<Arc<(Mutex<bool>, Condvar)>> = Vec::with_capacity(prepared.len());

    for prep in &prepared {
        let (tx, rx) =
            std::sync::mpsc::sync_channel::<Result<RecordBatch, String>>(HOT_STRIPE_CHANNEL_CAP);
        let first_pull = Arc::new((Mutex::new(false), Condvar::new()));
        stream_inputs.push(DuckDbStreamInput {
            schema: Arc::clone(&prep.schema),
            rx,
            first_pull: Arc::clone(&first_pull),
        });
        all_first_pulls.push(Arc::clone(&first_pull));
        producers_meta.push((tx, first_pull));
    }

    let mut compiled_meta: Option<(
        String,
        Vec<String>,
        HashSet<String>,
        HashMap<String, String>,
        bool,
    )> = None;
    let prepared_ref = &prepared;
    let cold_cfg_ref = &cold_stream_duckdb_cfg;

    let (query_res, prod_results) = std::thread::scope(|scope_handle| {
        let stop_flag_ref = &stop_flag;
        let mut handles = Vec::with_capacity(prepared_ref.len());

        for (idx, (tx, first_pull)) in producers_meta.into_iter().enumerate() {
            let prep = &prepared_ref[idx];
            let branch = &branches[idx];
            let wave_size = if mem_mib <= 5_120 {
                2
            } else {
                hot_stripe_wave_size_for(mem_mib, prep.pass1_col_specs.len(), false)
            };

            let handle = scope_handle.spawn(
                move || -> Result<(ColdQueryStats, usize, u64, usize, bool), String> {
                    // Pull-triggered barrier: wait until DuckDB's `StreamArrowVTab::func()` pulls
                    // this branch (or the query finishes/cancels) BEFORE decoding any hot stripe or
                    // acquiring any `cold_parquet_pool` slice!
                    {
                        let (lock, cvar) = &*first_pull;
                        let mut pulled = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while !*pulled {
                            if stop_flag_ref.load(Ordering::Acquire) {
                                return Ok((ColdQueryStats::default(), 0, 0, 0, false));
                            }
                            if let Err(e) = check_cancel(cancel) {
                                stop_flag_ref.store(true, Ordering::Release);
                                return Err(e);
                            }
                            let (guard, _) = cvar
                                .wait_timeout(pulled, Duration::from_millis(25))
                                .unwrap_or_else(|e| e.into_inner());
                            pulled = guard;
                        }
                    }
                    if stop_flag_ref.load(Ordering::Acquire) {
                        return Ok((ColdQueryStats::default(), 0, 0, 0, false));
                    }

                    let mut local_cold_stats = ColdQueryStats::default();
                    let mut local_scanned = 0usize;
                    let mut streamed_bytes = 0u64;
                    let mut rows_emitted = 0usize;
                    let receiver_closed = Cell::new(false);

                    let mut send_batch = |rb: RecordBatch| -> Result<bool, String> {
                        if rb.num_rows() == 0 {
                            return Ok(true);
                        }
                        let n_rows = rb.num_rows();
                        streamed_bytes =
                            streamed_bytes.saturating_add(rb.get_array_memory_size() as u64);
                        if tx.send(Ok(rb)).is_ok() {
                            rows_emitted = rows_emitted.saturating_add(n_rows);
                            Ok(true)
                        } else {
                            // Early stop on THIS branch (e.g. `maxout=N` or `LIMIT` on RHS) must
                            // NOT set global `stop_flag` so sibling branches continue cleanly!
                            receiver_closed.set(true);
                            Ok(false)
                        }
                    };

                    // 1. Stream normal cold Parquet segments slice-by-slice.
                    if !prep.normal_cold_to_stream.is_empty() {
                        if let (Some(cstore), Some(cdir)) = (cold_store, cold_cache_dir) {
                            if let Some(t) = telemetry_ref {
                                t.add_stripes_total(prep.normal_cold_to_stream.len() as u64);
                            }
                            match stream_cold_parquet_into_channel(
                                &mut send_batch,
                                &prep.pass1_col_specs,
                                branch.scan_filter,
                                &prep.normal_cold_to_stream,
                                cstore,
                                cdir,
                                branch.rbac,
                                cold_cfg_ref,
                                cold_slice_gate,
                                lane.cold_parquet_pool(),
                                branch.time_range.0,
                                branch.time_range.1,
                                branch.class_uid_hint,
                                prep.select_all_fields,
                                prep.pass1_needs_all_text,
                                &prep.cold_needed_cols,
                                cancel,
                            ) {
                                Ok((cstats, c_scanned, stopped_early)) => {
                                    if let Some(t) = telemetry_ref {
                                        let cold_units = (cstats.cold_segments_read as u64).max(1);
                                        t.record_stripe(c_scanned as u64, 0);
                                        for _ in 1..cold_units {
                                            t.record_stripe(0, 0);
                                        }
                                    }
                                    local_cold_stats.cold_segments_read += cstats.cold_segments_read;
                                    local_cold_stats.cold_cache_hits += cstats.cold_cache_hits;
                                    local_cold_stats.cold_remote_fetches +=
                                        cstats.cold_remote_fetches;
                                    local_cold_stats.cold_rows_scanned = local_cold_stats
                                        .cold_rows_scanned
                                        .saturating_add(cstats.cold_rows_scanned);
                                    local_cold_stats.cold_rows_matched = local_cold_stats
                                        .cold_rows_matched
                                        .saturating_add(cstats.cold_rows_matched);
                                    if cstats.truncated {
                                        local_cold_stats.truncated = true;
                                    }
                                    local_scanned = local_scanned.saturating_add(c_scanned);
                                    if stopped_early || receiver_closed.get() {
                                        return Ok((
                                            local_cold_stats,
                                            local_scanned,
                                            streamed_bytes,
                                            rows_emitted,
                                            receiver_closed.get(),
                                        ));
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e.clone()));
                                    return Err(e);
                                }
                            }
                        }
                    }

                    // 2. Decode hot stripes in bounded parallel waves on `QUERY_CPU_POOL`, keeping
                    //    all blocking `tx.send(...)` strictly OFF `QUERY_CPU_POOL`.
                    let filter_arrays = prep.compiled_filter.referenced_array_paths();
                    let filter_scalars = prep.compiled_filter.referenced_scalar_fields();
                    let tasks = collect_hot_stripe_tasks(
                        branch.segments,
                        branch.rbac,
                        branch.time_range.0,
                        branch.time_range.1,
                        false,
                    );
                    if let Some(t) = telemetry_ref {
                        t.add_stripes_total(tasks.len() as u64);
                    }

                    'waves: for wave in tasks.chunks(wave_size) {
                        if stop_flag_ref.load(Ordering::Acquire) || receiver_closed.get() {
                            break 'waves;
                        }
                        if let Err(e) = check_cancel(cancel) {
                            stop_flag_ref.store(true, Ordering::Release);
                            let _ = tx.send(Err(e.clone()));
                            return Err(e);
                        }

                        let outcomes = query_cpu_pool_par_map(wave, |task| {
                            decode_hot_stripe_task(
                                task,
                                branch.segments,
                                branch.scan_filter,
                                &prep.compiled_filter,
                                &filter_arrays,
                                &filter_scalars,
                                &prep.pass1_col_specs,
                                prep.pass1_needs_all_text,
                                prep.use_two_pass,
                                cancel,
                                stop_flag_ref,
                                telemetry_ref,
                            )
                        });

                        for outcome in outcomes {
                            if let Err(e) = check_cancel(cancel) {
                                stop_flag_ref.store(true, Ordering::Release);
                                let _ = tx.send(Err(e.clone()));
                                return Err(e);
                            }
                            match outcome {
                                Ok(HotStripeDecodeOutcome::Cancelled) => break 'waves,
                                Ok(HotStripeDecodeOutcome::Pruned) => {}
                                Ok(HotStripeDecodeOutcome::Empty { rows_scanned: n }) => {
                                    local_scanned = local_scanned.saturating_add(n);
                                }
                                Ok(HotStripeDecodeOutcome::Batch {
                                    batch,
                                    rows_scanned: n,
                                    ..
                                }) => {
                                    local_scanned = local_scanned.saturating_add(n);
                                    if !send_batch(batch)? {
                                        break 'waves;
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e.clone()));
                                    return Err(e);
                                }
                            }
                        }
                    }

                    // 3. Stream any restricted-scope cold `2004` rows verified by origin provenance.
                    if !stop_flag_ref.load(Ordering::Acquire) && !receiver_closed.get() {
                        for chunk in prep.restricted_2004_buf.chunks(8_192) {
                            if let Err(e) = check_cancel(cancel) {
                                stop_flag_ref.store(true, Ordering::Release);
                                let _ = tx.send(Err(e.clone()));
                                return Err(e);
                            }
                            let rb = match build_cold_json_record_batch(
                                chunk,
                                &prep.pass1_col_specs,
                                prep.pass1_needs_all_text,
                            ) {
                                Ok(rb) => rb,
                                Err(e) => {
                                    let _ = tx.send(Err(e.clone()));
                                    return Err(e);
                                }
                            };
                            if !send_batch(rb)? {
                                break;
                            }
                        }
                    }

                    Ok((
                        local_cold_stats,
                        local_scanned,
                        streamed_bytes,
                        rows_emitted,
                        receiver_closed.get(),
                    ))
                },
            );
            handles.push(handle);
        }

        let qres = executor.query_sql_over_streams_limited_with_cancel(
            stream_inputs,
            |tokens| {
                if tokens.len() != prepared_ref.len() {
                    anyhow::bail!(
                        "token count {} did not match branch count {}",
                        tokens.len(),
                        prepared_ref.len()
                    );
                }
                let compiled_inputs: Vec<CompiledBranchInput<'_>> = prepared_ref
                    .iter()
                    .zip(branches.iter())
                    .zip(tokens.iter())
                    .map(|((prep, br), &(hi, lo))| CompiledBranchInput {
                        branch_id: prep.branch_id,
                        base_rel: format!(
                            "ocsf_stream_arrow(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"
                        ),
                        input_cols: &prep.input_cols,
                        input_types: &prep.input_types,
                        array_leaf_cols: &prep.array_leaf_cols,
                        logical_to_duckdb: &prep.logical_to_duckdb,
                        duckdb_to_logical: &prep.duckdb_to_logical,
                        stages: br.stages,
                        start_ms: br.time_range.0,
                        end_ms: br.time_range.1,
                        class_uid_hint: br.class_uid_hint,
                    })
                    .collect();

                let c = compile_multi_branch_duckdb_pipeline(
                    &compiled_inputs,
                    now_ms,
                    Some(probe_limit),
                    prepared_ref[0].use_two_pass,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let sql = c.sql.clone();
                compiled_meta = Some((
                    c.sql,
                    c.output_cols,
                    c.output_array_leaf_cols,
                    c.output_duckdb_to_logical,
                    c.is_aggregated,
                ));
                Ok(sql)
            },
            result_limit,
            cancel.map(AgentLaneCancelToken::cancel_flag_arc),
        );

        // Signal & wake EVERY producer thread (including any branch DuckDB short-circuited without
        // pulling) before joining so threads exit immediately with zero 25ms wait!
        stop_flag_ref.store(true, Ordering::Release);
        for fp in &all_first_pulls {
            let (lock, cvar) = &**fp;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            *g = true;
            cvar.notify_all();
        }

        let joined: Vec<Result<(ColdQueryStats, usize, u64, usize, bool), String>> = handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("Gear-2 multi-branch Arrow producer panicked".to_string()))
            })
            .collect();

        (qres, joined)
    });

    // ALWAYS mark the pooled DuckDB executor dirty after multi-branch execution so large C++
    // hash-join arenas are freed & `malloc_trim(0)`'d cleanly!
    pooled_exec.mark_dirty();

    // Aggregate initial + streamed metrics across all branches.
    let mut rows_scanned: usize = prepared.iter().map(|p| p.initial_rows_scanned).sum();
    let mut cold_stats = ColdQueryStats::default();
    for p in &prepared {
        merge_cold_stats(&mut cold_stats, &p.initial_cold_stats);
    }
    let mut duckdb_streamed_bytes = 0u64;
    let mut first_prod_err: Option<String> = None;
    let mut maxout_truncated_caps: Vec<usize> = Vec::new();

    for (idx, pres) in prod_results.into_iter().enumerate() {
        match pres {
            Ok((cstats, p_scanned, p_bytes, p_rows_emitted, p_receiver_closed)) => {
                merge_cold_stats(&mut cold_stats, &cstats);
                rows_scanned = rows_scanned.saturating_add(p_scanned);
                duckdb_streamed_bytes = duckdb_streamed_bytes.saturating_add(p_bytes);
                if let (Some(prep), Some(br)) = (prepared.get(idx), branches.get(idx)) {
                    if let Some(cap) = prep.maxout_cap {
                        let rhs_may_shrink = br.stages.iter().any(|c| {
                            matches!(
                                c,
                                Command::Where { .. }
                                    | Command::Stats { .. }
                                    | Command::Chart { .. }
                                    | Command::Timechart { .. }
                                    | Command::Top { .. }
                                    | Command::Rare { .. }
                                    | Command::Dedup { .. }
                                    | Command::Head { .. }
                                    | Command::Tail { .. }
                                    | Command::Sample { .. }
                                    | Command::Join { .. }
                            )
                        });
                        if p_receiver_closed || (!rhs_may_shrink && p_rows_emitted > cap) {
                            maxout_truncated_caps.push(cap);
                        }
                    }
                }
            }
            Err(e) => {
                if first_prod_err.is_none() {
                    first_prod_err = Some(e);
                }
            }
        }
    }

    let is_cancelled = cancel.is_some_and(AgentLaneCancelToken::is_cancelled);
    let (raw_cols, raw_rows, stream_truncated) = match query_res {
        Ok(triple) => triple,
        Err(e) => {
            drop(_interrupt_scope);
            drop(pooled_exec);
            drop(_duck_permit);
            return Err(map_multi_branch_duckdb_error(&e, is_cancelled));
        }
    };
    if is_cancelled {
        drop(_interrupt_scope);
        drop(pooled_exec);
        drop(_duck_permit);
        return Err("Query cancelled or timed out".to_string());
    }
    if let Some(prod_err) = first_prod_err {
        drop(_interrupt_scope);
        drop(pooled_exec);
        drop(_duck_permit);
        return Err(prod_err);
    }

    // Disarm interrupt callback BEFORE returning pooled DuckDB connection and concurrency permit.
    drop(_interrupt_scope);
    let result_bytes_capped = executor.take_result_bytes_capped();
    drop(pooled_exec);
    drop(_duck_permit);

    let (
        executed_sql,
        compiled_output_cols,
        output_array_leaf_cols,
        output_duckdb_to_logical,
        is_aggregated,
    ) = compiled_meta
        .unwrap_or_else(|| (String::new(), Vec::new(), HashSet::new(), HashMap::new(), false));

    let lhs_prep = &prepared[0];
    let use_two_pass = lhs_prep.use_two_pass;

    let (final_cols, rows, truncated, bytes_truncated) = if use_two_pass {
        let (wide_final_cols, dropped_orig_cols) = compute_wide_output_columns_and_drops(
            &lhs_prep.wide_logical_cols,
            branches[0].stages,
            branches[0].class_uid_hint,
        );
        let (hydrated_rows, hydrate_trunc, budget_hit) = hydrate_winning_value_rows_from_segments(
            &raw_cols,
            raw_rows,
            result_limit,
            branches[0].segments,
            &lhs_prep.wide_col_specs,
            &wide_final_cols,
            &dropped_orig_cols,
            &output_array_leaf_cols,
            effective_byte_budget,
            cancel,
        )?;
        let any_byte_stop = result_bytes_capped || budget_hit;
        (
            wide_final_cols,
            hydrated_rows,
            stream_truncated || hydrate_trunc || any_byte_stop,
            any_byte_stop,
        )
    } else {
        let has_explicit_projection = branches[0].stages.iter().any(|c| {
            matches!(c, Command::Fields { keep: true, .. })
                || matches!(
                    c,
                    Command::Table { fields } if !(fields.len() == 1 && fields[0].name == "*")
                )
        });
        let format_as_raw_events = lhs_prep.select_all_fields && !is_aggregated;
        let is_explicit_projection =
            branches[0].is_raw_output && has_explicit_projection && !is_aggregated;
        let has_explicit_timestamp_col = compiled_output_cols.iter().any(|c| {
            output_duckdb_to_logical
                .get(c)
                .map(String::as_str)
                .unwrap_or(c.as_str())
                == "timestamp"
        });
        let (_, mut dropped_cols) = if format_as_raw_events && !lhs_has_join {
            compute_wide_output_columns_and_drops(
                &lhs_prep.wide_logical_cols,
                branches[0].stages,
                branches[0].class_uid_hint,
            )
        } else {
            (Vec::new(), HashSet::new())
        };
        if format_as_raw_events && lhs_has_join {
            let (_, join_drops) = compute_wide_output_columns_and_drops(
                &[],
                branches[0].stages,
                branches[0].class_uid_hint,
            );
            if join_drops.contains("_id") || join_drops.contains("id") {
                dropped_cols.insert("_id".to_string());
            }
        }
        let restored_raw_cols =
            restore_duckdb_col_names(raw_cols.clone(), &output_duckdb_to_logical);
        let restored_array_leaf_cols: HashSet<String> = if output_duckdb_to_logical.is_empty() {
            output_array_leaf_cols.clone()
        } else {
            let mut mapped = HashSet::with_capacity(output_array_leaf_cols.len());
            for (raw_c, restored_c) in raw_cols.iter().zip(&restored_raw_cols) {
                if output_array_leaf_cols.contains(raw_c) {
                    mapped.insert(restored_c.clone());
                }
            }
            for c in &output_array_leaf_cols {
                mapped.insert(
                    output_duckdb_to_logical
                        .get(c)
                        .cloned()
                        .unwrap_or_else(|| c.clone()),
                );
            }
            mapped
        };
        let (cols_out, mut rows_out, json_budget_hit) = value_rows_to_ui_json_rows(
            restored_raw_cols,
            raw_rows,
            result_limit,
            format_as_raw_events,
            is_timechart,
            &restored_array_leaf_cols,
            &dropped_cols,
            effective_byte_budget,
        );
        if is_explicit_projection && !has_explicit_timestamp_col {
            for v in &mut rows_out {
                if let Some(obj) = v.as_object_mut() {
                    if !obj.contains_key("timestamp") {
                        if let Some(ms) = obj.get("event_time_ms").and_then(val_to_i64) {
                            obj.remove("event_time_ms");
                            obj.insert(
                                "timestamp".to_string(),
                                Value::String(format_epoch_ms_rfc3339(ms)),
                            );
                        }
                    }
                }
            }
        }
        let mut cols = if cols_out.is_empty() {
            result_column_names(
                restore_duckdb_col_names(compiled_output_cols, &output_duckdb_to_logical),
                format_as_raw_events,
            )
        } else {
            cols_out
        };
        if is_explicit_projection {
            cols = super::fields::normalize_ui_column_order(cols);
        }
        let any_byte_stop = result_bytes_capped || json_budget_hit;
        (
            cols,
            rows_out,
            stream_truncated || any_byte_stop,
            any_byte_stop,
        )
    };

    if bytes_truncated && rows.is_empty() {
        return Err(format!(
            "Result byte limit exceeded: matching row exceeds max_result_bytes \
             ({effective_byte_budget} bytes); project fewer columns with `| table` or narrow the query"
        ));
    }

    Ok(DuckDbPushdownResult {
        columns: final_cols,
        rows,
        rows_scanned,
        executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
        generated_sql: executed_sql,
        is_aggregated,
        truncated: truncated || cold_stats.truncated,
        bytes_truncated,
        cold_stats,
        late_materialized: use_two_pass,
        duckdb_input_cols,
        duckdb_streamed_bytes,
        maxout_truncated_caps,
    })
}

fn merge_cold_stats(dst: &mut ColdQueryStats, src: &ColdQueryStats) {
    dst.cold_segments_considered += src.cold_segments_considered;
    dst.cold_segments_pruned_time_or_class += src.cold_segments_pruned_time_or_class;
    dst.cold_segments_pruned_rbac += src.cold_segments_pruned_rbac;
    dst.cold_segments_read += src.cold_segments_read;
    dst.cold_cache_hits += src.cold_cache_hits;
    dst.cold_remote_fetches += src.cold_remote_fetches;
    dst.cold_rows_scanned = dst.cold_rows_scanned.saturating_add(src.cold_rows_scanned);
    dst.cold_rows_matched = dst.cold_rows_matched.saturating_add(src.cold_rows_matched);
    if src.truncated {
        dst.truncated = true;
    }
    if let Some(ts) = src.unscanned_cold_max_event_time_ms {
        dst.unscanned_cold_max_event_time_ms = Some(
            dst.unscanned_cold_max_event_time_ms
                .map_or(ts, |prev| prev.max(ts)),
        );
    }
}

/// Convert positional `(columns, Vec<Vec<Value>>)` returned by
/// `query_sql_over_streams_limited_with_cancel` into UI-ready `Vec<Value>` objects matching
/// `arrow_batches_to_json_rows_with_array_leaves_and_drops`.
#[allow(clippy::too_many_arguments)]
fn value_rows_to_ui_json_rows(
    col_names: Vec<String>,
    raw_rows: Vec<Vec<Value>>,
    max_rows: usize,
    is_raw_events: bool,
    is_timechart: bool,
    array_leaf_cols: &HashSet<String>,
    dropped_cols: &HashSet<String>,
    byte_budget: usize,
) -> (Vec<String>, Vec<Value>, bool) {
    if col_names.is_empty() || raw_rows.is_empty() {
        return (result_column_names(col_names, is_raw_events), Vec::new(), false);
    }
    let present_non_internal: HashSet<&str> = col_names
        .iter()
        .map(String::as_str)
        .filter(|n| !is_internal_storage_column(n))
        .collect();
    let has_explicit_id = col_names.iter().any(|c| c == "id");
    let id_dropped = dropped_cols.contains("_id") || dropped_cols.contains("id");
    let num_cols = col_names.len();
    let mut out = Vec::with_capacity(raw_rows.len().min(max_rows).min(65_536));
    let mut row_bytes = 0usize;
    let mut budget_hit = false;

    for row_vals in raw_rows {
        if out.len() >= max_rows {
            break;
        }
        let val_obj = if is_raw_events {
            let mut obj = Map::with_capacity(num_cols + 4);
            let mut raw_id: Option<String> = None;
            let mut meta_uid: Option<String> = None;
            let mut event_ms: Option<i64> = None;
            let mut source_type: Option<String> = None;
            let mut class_uid: Option<i64> = None;
            let mut unmapped_tail_raw: Option<String> = None;

            for (c_idx, raw_val) in row_vals.into_iter().enumerate() {
                let Some(name) = col_names.get(c_idx) else {
                    break;
                };
                let val = decode_array_leaf_json_value(raw_val, array_leaf_cols.contains(name));
                if name == "_id" {
                    if let Value::String(ref s) = val {
                        if !s.is_empty() {
                            raw_id = Some(s.clone());
                        }
                    }
                    continue;
                }
                if name == "event_time_ms" {
                    event_ms = val_to_i64(&val);
                    continue;
                }
                if name == UNMAPPED_TAIL_COLUMN {
                    if let Value::String(s) = val {
                        if !s.is_empty() {
                            unmapped_tail_raw = Some(s);
                        }
                    }
                    continue;
                }
                if is_internal_storage_column(name) || name.starts_with("__nano_") {
                    continue;
                }
                if name == "metadata.uid" {
                    if let Value::String(ref s) = val {
                        if !s.is_empty() {
                            meta_uid = Some(s.clone());
                        }
                    }
                } else if name == "source_type" || name == "metadata.log_source" {
                    if source_type.is_none() {
                        if let Value::String(ref s) = val {
                            if !s.is_empty() {
                                source_type = Some(s.clone());
                            }
                        }
                    }
                } else if name == "class_uid" {
                    class_uid = val_to_i64(&val);
                }
                if is_non_empty_json(&val) {
                    obj.insert(name.clone(), val);
                }
            }

            if let Some(ref tail_str) = unmapped_tail_raw {
                unpack_unmapped_tail_into_row(
                    tail_str,
                    &mut obj,
                    Some(dropped_cols),
                    Some(&present_non_internal),
                );
            }
            if let Some(id_val) = raw_id.or_else(|| (!id_dropped).then_some(meta_uid).flatten()) {
                obj.insert("id".to_string(), Value::String(id_val));
            } else if !id_dropped {
                obj.insert("id".to_string(), Value::String(String::new()));
            }
            obj.insert(
                "timestamp".to_string(),
                Value::String(format_epoch_ms_rfc3339(event_ms.unwrap_or(0))),
            );
            obj.insert(
                "source_type".to_string(),
                Value::String(source_type.unwrap_or_default()),
            );
            obj.insert(
                "class_uid".to_string(),
                Value::Number(class_uid.unwrap_or(0).into()),
            );
            Value::Object(obj)
        } else {
            let mut obj = Map::with_capacity(num_cols + 3);
            let mut bucket_ms: Option<i64> = None;
            for (c_idx, raw_val) in row_vals.into_iter().enumerate() {
                let Some(name) = col_names.get(c_idx) else {
                    break;
                };
                if name.starts_with("__nano_") {
                    continue;
                }
                let val = decode_array_leaf_json_value(raw_val, array_leaf_cols.contains(name));
                if name == "_time_bucket_ms" {
                    bucket_ms = val_to_i64(&val);
                    continue;
                }
                if !has_explicit_id && name == "_id" {
                    obj.insert("id".to_string(), val);
                    continue;
                }
                obj.insert(name.clone(), val);
            }
            if let Some(ms) = bucket_ms {
                let iso = format_epoch_ms_rfc3339(ms);
                obj.entry("time_bucket".to_string())
                    .or_insert_with(|| Value::String(iso.clone()));
                obj.entry("_time".to_string())
                    .or_insert_with(|| Value::String(iso.clone()));
                if is_timechart {
                    obj.entry("time".to_string())
                        .or_insert_with(|| Value::String(iso));
                }
            }
            Value::Object(obj)
        };

        let cost = json_value_cost(&val_obj);
        if byte_budget > 0 && row_bytes.saturating_add(cost) > byte_budget {
            budget_hit = true;
            break;
        }
        row_bytes = row_bytes.saturating_add(cost);
        out.push(val_obj);
    }

    (result_column_names(col_names, is_raw_events), out, budget_hit)
}

/// Pass-2 targeted point hydration for Two-Pass `_row_addr` Late Materialization over multi-branch
/// `IN [subsearch]` Pass-1 positional `Vec<Vec<Value>>` rows.
#[allow(clippy::too_many_arguments)]
fn hydrate_winning_value_rows_from_segments(
    p1_cols: &[String],
    p1_rows: Vec<Vec<Value>>,
    result_limit: usize,
    segments: &[Arc<SegmentReader>],
    wide_col_specs: &[ScanColSpec],
    final_cols: &[String],
    dropped_orig_cols: &HashSet<String>,
    pass1_output_array_leaf_cols: &HashSet<String>,
    byte_budget: usize,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<(Vec<Value>, bool, bool), String> {
    let total_fetched = p1_rows.len();
    let truncated = total_fetched > result_limit;
    let win_count = total_fetched.min(result_limit);
    if win_count == 0 {
        return Ok((Vec::new(), truncated, false));
    }

    let addr_idx = p1_cols
        .iter()
        .position(|c| c == ROW_ADDR_COL)
        .ok_or_else(|| "Two-Pass late materialization missing `_row_addr` column".to_string())?;

    let mut overlay_col_names: Vec<String> = Vec::new();
    let mut overlay_indices: Vec<(usize, String, bool)> = Vec::new();
    for (i, col) in p1_cols.iter().enumerate() {
        if col != ROW_ADDR_COL && col != "_all_text_leaves" && !col.starts_with("__nano_") {
            overlay_col_names.push(col.clone());
            overlay_indices.push((i, col.clone(), pass1_output_array_leaf_cols.contains(col)));
        }
    }

    let mut overlays: Vec<HashMap<String, Value>> = Vec::with_capacity(win_count);
    let mut targets: Vec<(usize, u32, u32)> = Vec::with_capacity(win_count);

    for row in p1_rows.into_iter().take(win_count) {
        let addr_val = row
            .get(addr_idx)
            .ok_or_else(|| "Two-Pass row missing `_row_addr` cell".to_string())?;
        let addr = val_to_u64(addr_val)
            .ok_or_else(|| format!("Two-Pass `_row_addr` cell is not a u64: {addr_val:?}"))?;
        let (seg_idx, stripe_idx, row_idx) = decode_row_addr(addr);
        if seg_idx >= segments.len() {
            return Err(format!(
                "Two-Pass `_row_addr` seg_idx {seg_idx} out of bounds (len={})",
                segments.len()
            ));
        }
        let mut row_overlay = HashMap::with_capacity(overlay_indices.len());
        for &(col_i, ref col_name, is_arr_leaf) in &overlay_indices {
            if let Some(cell) = row.get(col_i) {
                let val = decode_array_leaf_json_value(cell.clone(), is_arr_leaf);
                row_overlay.insert(col_name.clone(), val);
            }
        }
        overlays.push(row_overlay);
        targets.push((seg_idx, stripe_idx, row_idx));
    }

    let overlay_set: HashSet<&str> = overlay_col_names.iter().map(String::as_str).collect();
    let spec_by_name: HashMap<&str, &ScanColSpec> = wide_col_specs
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();

    #[inline]
    fn is_hydrate_envelope_col(name: &str) -> bool {
        matches!(
            name,
            "_id"
                | "id"
                | "event_time_ms"
                | "_event_time_ms"
                | "source_type"
                | "_source_type"
                | "class_uid"
                | "_class_uid"
                | "metadata.log_source"
                | "metadata.uid"
                | "ocsf_version"
                | "_ocsf_version"
        )
    }

    let winning_seg_indices: HashSet<usize> = targets.iter().map(|&(s, _, _)| s).collect();
    let mut winning_seg_cols: HashSet<&str> = HashSet::new();
    let mut any_winning_has_arrays = false;
    for &seg_idx in &winning_seg_indices {
        let seg = &segments[seg_idx];
        for c in seg.scalar_columns() {
            winning_seg_cols.insert(c.as_str());
        }
        for a in seg.array_paths() {
            if !a.is_empty() {
                winning_seg_cols.insert(a.as_str());
                any_winning_has_arrays = true;
            }
        }
    }

    let winning_hydrate_specs: Vec<&ScanColSpec> = wide_col_specs
        .iter()
        .filter(|s| {
            let n = s.name.as_str();
            if dropped_orig_cols.contains(n) || overlay_set.contains(n) {
                return false;
            }
            if !(n == "_id"
                || n == "event_time_ms"
                || n == UNMAPPED_TAIL_COLUMN
                || !is_internal_storage_column(n))
            {
                return false;
            }
            is_hydrate_envelope_col(n)
                || winning_seg_cols.contains(n)
                || (any_winning_has_arrays && s.is_array_leaf)
        })
        .collect();
    let winning_final_cols: Vec<&String> = final_cols
        .iter()
        .filter(|col_name| {
            let n = col_name.as_str();
            overlay_set.contains(n)
                || is_hydrate_envelope_col(n)
                || winning_seg_cols.contains(n)
                || (any_winning_has_arrays && spec_by_name.get(n).is_some_and(|s| s.is_array_leaf))
        })
        .collect();

    let mut rows: Vec<Value> = Vec::with_capacity(win_count.min(65_536));
    let mut row_bytes = 0usize;
    let mut budget_hit = false;

    for chunk_start in (0..targets.len()).step_by(HYDRATE_CHUNK_ROWS) {
        let chunk_end = (chunk_start + HYDRATE_CHUNK_ROWS).min(targets.len());
        let mut by_stripe: BTreeMap<(usize, u32), Vec<(usize, u32)>> = BTreeMap::new();
        for (pos, &(seg_idx, stripe_idx, row_idx)) in
            targets[chunk_start..chunk_end].iter().enumerate()
        {
            by_stripe
                .entry((seg_idx, stripe_idx))
                .or_default()
                .push((chunk_start + pos, row_idx));
        }
        let stripe_groups: Vec<((usize, u32), Vec<(usize, u32)>)> = by_stripe.into_iter().collect();

        let hydrated_chunks: Vec<Result<Vec<(usize, Value)>, String>> =
            query_cpu_pool_par_map(&stripe_groups, |&((seg_idx, stripe_idx), ref row_targets)| {
                check_cancel(cancel)?;
                let seg = &segments[seg_idx];
                let s_dir = seg.stripe_dir(stripe_idx).ok_or_else(|| {
                    format!("Two-Pass hydration missing stripe {stripe_idx} in seg {seg_idx}")
                })?;

                let stripe_has_col = |n: &str| -> bool {
                    is_hydrate_envelope_col(n)
                        || s_dir.columns.contains_key(n)
                        || (!s_dir.arrays.is_empty()
                            && (s_dir.arrays.contains_key(normalize_array_path(n))
                                || resolve_array_leaf_in_stripe(n, s_dir).is_some()))
                };
                let stripe_hydrate_specs: Vec<&ScanColSpec> = winning_hydrate_specs
                    .iter()
                    .copied()
                    .filter(|s| stripe_has_col(s.name.as_str()))
                    .collect();
                let stripe_final_cols: Vec<&String> = winning_final_cols
                    .iter()
                    .copied()
                    .filter(|col_name| {
                        let n = col_name.as_str();
                        overlay_set.contains(n) || stripe_has_col(n)
                    })
                    .collect();

                let mut phys_cols: BTreeSet<String> = BTreeSet::new();
                let mut arr_paths: BTreeSet<String> = BTreeSet::new();
                for spec in &stripe_hydrate_specs {
                    push_physical_cols_for_logical(&spec.name, seg, s_dir, None, &mut phys_cols);
                    push_array_paths_for_logical(&spec.name, s_dir, &mut arr_paths);
                    if needs_unmapped_tail_for_logical(&spec.name, seg, s_dir) {
                        phys_cols.insert(UNMAPPED_TAIL_COLUMN.to_string());
                    }
                }
                let phys_refs: Vec<&str> = phys_cols.iter().map(String::as_str).collect();
                let batch = seg
                    .read_stripe_columns(stripe_idx, &phys_refs)
                    .map_err(|e| format!("Two-Pass hydration stripe read failed: {e}"))?;
                let mut arrays: HashMap<String, ArrayStructStripe> = HashMap::new();
                for norm in arr_paths {
                    if let Ok(loaded) = seg.read_array_struct_stripe(stripe_idx, &norm) {
                        arrays.insert(norm, loaded);
                    }
                }

                let (single_st, row_sts) = build_row_source_type_lookup(seg, stripe_idx);
                let view = PushdownStripeView::new(
                    &batch,
                    &arrays,
                    seg.ocsf_version(),
                    seg.class_uid(),
                    single_st,
                    row_sts.as_deref(),
                    stripe_hydrate_specs.iter().map(|s| s.name.as_str()),
                );

                let mut out = Vec::with_capacity(row_targets.len());
                for &(result_pos, row_idx_u32) in row_targets {
                    let r = row_idx_u32 as usize;
                    let row_overlay = &overlays[result_pos];

                    let mut obj = Map::with_capacity(stripe_final_cols.len() + 4);
                    let mut raw_id: Option<String> = None;
                    let mut meta_uid: Option<String> = None;
                    let mut event_ms: Option<i64> = None;
                    let mut source_type: Option<String> = None;
                    let mut class_uid: Option<i64> = None;
                    let mut unmapped_tail_raw: Option<String> = None;

                    for &col_name in &stripe_final_cols {
                        let name = col_name.as_str();
                        let val = if let Some(ov) = row_overlay.get(name) {
                            ov.clone()
                        } else if name == "_id"
                            || name == "event_time_ms"
                            || name == UNMAPPED_TAIL_COLUMN
                            || !is_internal_storage_column(name)
                        {
                            if let Some(spec) = spec_by_name.get(name) {
                                stripe_view_cell_to_json(&view, spec, r)
                            } else {
                                Value::Null
                            }
                        } else {
                            continue;
                        };

                        if name == "_id" {
                            if let Value::String(ref s) = val {
                                if !s.is_empty() {
                                    raw_id = Some(s.clone());
                                }
                            }
                            continue;
                        }
                        if name == "event_time_ms" {
                            event_ms = val_to_i64(&val);
                            continue;
                        }
                        if name == UNMAPPED_TAIL_COLUMN {
                            if let Value::String(s) = val {
                                if !s.is_empty() {
                                    unmapped_tail_raw = Some(s);
                                }
                            }
                            continue;
                        }
                        if is_internal_storage_column(name) {
                            continue;
                        }
                        if name == "metadata.uid" {
                            if let Value::String(ref s) = val {
                                if !s.is_empty() {
                                    meta_uid = Some(s.clone());
                                }
                            }
                        } else if name == "source_type" || name == "metadata.log_source" {
                            if source_type.is_none() {
                                if let Value::String(ref s) = val {
                                    if !s.is_empty() {
                                        source_type = Some(s.clone());
                                    }
                                }
                            }
                        } else if name == "class_uid" {
                            class_uid = val_to_i64(&val);
                        }
                        if is_non_empty_json(&val) {
                            obj.insert(col_name.clone(), val);
                        }
                    }

                    if let Some(ref tail_str) = unmapped_tail_raw {
                        unpack_unmapped_tail_into_row(
                            tail_str,
                            &mut obj,
                            Some(dropped_orig_cols),
                            Some(&overlay_set),
                        );
                    }

                    let id_dropped =
                        dropped_orig_cols.contains("_id") || dropped_orig_cols.contains("id");
                    if let Some(id_val) =
                        raw_id.or_else(|| (!id_dropped).then_some(meta_uid).flatten())
                    {
                        obj.insert("id".to_string(), Value::String(id_val));
                    } else if !id_dropped {
                        obj.insert("id".to_string(), Value::String(String::new()));
                    }
                    obj.insert(
                        "timestamp".to_string(),
                        Value::String(format_epoch_ms_rfc3339(event_ms.unwrap_or(0))),
                    );
                    obj.insert(
                        "source_type".to_string(),
                        Value::String(source_type.unwrap_or_default()),
                    );
                    obj.insert(
                        "class_uid".to_string(),
                        Value::Number(class_uid.unwrap_or(0).into()),
                    );

                    out.push((result_pos, Value::Object(obj)));
                }
                Ok(out)
            });

        let mut ordered_slots: Vec<Option<Value>> = vec![None; chunk_end - chunk_start];
        for chunk_res in hydrated_chunks {
            for (pos, val) in chunk_res? {
                ordered_slots[pos - chunk_start] = Some(val);
            }
        }
        for slot in ordered_slots {
            let v = slot.unwrap_or_else(|| Value::Object(Map::new()));
            let cost = json_value_cost(&v);
            if byte_budget > 0 && row_bytes.saturating_add(cost) > byte_budget {
                budget_hit = true;
                break;
            }
            row_bytes = row_bytes.saturating_add(cost);
            rows.push(v);
        }
        if budget_hit {
            break;
        }
    }

    Ok((rows, truncated || budget_hit, budget_hit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nano_ocsf::duckdb_pushdown::{
        command_preserves_row_addr_identity, command_pushable_to_duckdb,
        command_pushable_to_duckdb_at_depth, count_duckdb_subsearch_branches,
        duckdb_stages_contain_subsearch, in_subsearch_pushable_to_duckdb,
        search_expr_pushable_to_duckdb_at_depth, stages_allow_topk_time_prune,
    };
    use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
    use nano_spool::types::{OcsfRecord, OcsfVersion};
    use nanosiem_core::query::{
        Aggregation, Comparator, FieldRename, SortField, Value as CoreValue,
    };
    use serde_json::json;

    fn make_record(
        id_u64: u64,
        ts_ms: i64,
        class_uid: u32,
        source_type_id: u16,
        source_type: &str,
        payload: Value,
    ) -> OcsfRecord {
        let mut id = [0u8; 16];
        id[8..16].copy_from_slice(&id_u64.to_be_bytes());
        OcsfRecord {
            id,
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 5,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: source_type.to_string(),
            wire_bytes: payload.to_string().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    fn build_segment(seg_id: &str, recs: Vec<OcsfRecord>) -> Arc<SegmentReader> {
        let cfg = WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: "default".to_string(),
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
        Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap())
    }

    fn simple_query(expr: SearchExpr, cmds: Vec<Command>) -> Query {
        let mut q = Query::Search(expr);
        for cmd in cmds {
            q = Query::Piped {
                source: Box::new(q),
                command: cmd,
            };
        }
        q
    }

    #[test]
    fn eligibility_depth_dataset_and_pruning_guards() {
        let valid_sub = simple_query(
            SearchExpr::FieldFilter {
                field: "class_uid".into(),
                op: Comparator::Eq,
                value: CoreValue::Number(1007.0),
            },
            vec![Command::Rename {
                mappings: vec![FieldRename {
                    from: "process.file.hashes.value".into(),
                    to: "file.hashes.value".into(),
                }],
            }],
        );
        let join_cmd = Command::Join {
            join_type: JoinType::Inner,
            fields: vec!["file.hashes.value".into()],
            subsearch: Box::new(valid_sub.clone()),
            max: 1,
            overwrite: true,
            maxout: None,
            subsearch_dataset: None,
        };
        assert!(command_pushable_to_duckdb(&join_cmd));
        assert!(command_pushable_to_duckdb_at_depth(&join_cmd, 0));
        assert!(command_pushable_to_duckdb_at_depth(&join_cmd, 1));
        assert!(
            !command_pushable_to_duckdb_at_depth(&join_cmd, 2),
            "depth >= 2 must be rejected"
        );
        assert!(duckdb_stages_contain_subsearch(std::slice::from_ref(&join_cmd)));
        assert_eq!(count_duckdb_subsearch_branches(std::slice::from_ref(&join_cmd)), 1);

        // Non-Logs dataset must be rejected.
        let spans_join = Command::Join {
            join_type: JoinType::Inner,
            fields: vec!["trace_id".into()],
            subsearch: Box::new(valid_sub.clone()),
            max: 1,
            overwrite: true,
            maxout: None,
            subsearch_dataset: Some(Dataset::Spans),
        };
        assert!(!command_pushable_to_duckdb(&spans_join));

        // Unsupported stage (`Fillnull`) inside subsearch must be rejected.
        let bad_sub = simple_query(
            SearchExpr::Keyword("*".into()),
            vec![Command::Fillnull {
                value: "0".into(),
                fields: None,
            }],
        );
        let bad_join = Command::Join {
            join_type: JoinType::Left,
            fields: vec!["device.hostname".into()],
            subsearch: Box::new(bad_sub),
            max: 1,
            overwrite: true,
            maxout: None,
            subsearch_dataset: None,
        };
        assert!(!command_pushable_to_duckdb(&bad_join));

        // `IN [subsearch]` with single-field trailing `Return` is pushable; 2-field or mid-pipeline
        // `Return` is rejected.
        let ok_in_sub = simple_query(
            SearchExpr::Keyword("*".into()),
            vec![Command::Return {
                count: 1,
                fields: vec!["process.file.hashes.value".into()],
            }],
        );
        assert!(in_subsearch_pushable_to_duckdb(
            "file.hashes.value",
            &ok_in_sub,
            None,
            0
        ));
        assert!(!in_subsearch_pushable_to_duckdb(
            "file.hashes.value",
            &ok_in_sub,
            None,
            2
        ));
        let two_field_ret = simple_query(
            SearchExpr::Keyword("*".into()),
            vec![Command::Return {
                count: 1,
                fields: vec!["a".into(), "b".into()],
            }],
        );
        assert!(!in_subsearch_pushable_to_duckdb(
            "file.hashes.value",
            &two_field_ret,
            None,
            0
        ));
        let mid_ret = simple_query(
            SearchExpr::Keyword("*".into()),
            vec![
                Command::Return {
                    count: 1,
                    fields: vec!["a".into()],
                },
                Command::Head { count: 10 },
            ],
        );
        assert!(!in_subsearch_pushable_to_duckdb(
            "file.hashes.value",
            &mid_ret,
            None,
            0
        ));

        // Row-addr identity & Top-K time pruning guards.
        let where_in = Command::Where {
            condition: SearchExpr::InSubsearch {
                field: "file.hashes.value".into(),
                subsearch: Box::new(ok_in_sub),
                negated: false,
                subsearch_dataset: None,
            },
        };
        assert!(search_expr_pushable_to_duckdb_at_depth(
            match &where_in {
                Command::Where { condition } => condition,
                _ => unreachable!(),
            },
            0
        ));
        assert!(command_preserves_row_addr_identity(&where_in));
        assert!(!command_preserves_row_addr_identity(&join_cmd));
        let cols = vec!["event_time_ms".to_string()];
        assert!(!stages_allow_topk_time_prune(&[join_cmd], Some(4009), &cols));
        assert!(!stages_allow_topk_time_prune(&[where_in], Some(4009), &cols));

        // Branch cap > MAX_DUCKDB_SUBSEARCH_BRANCHES rejected by extractor.
        let too_many: Vec<Command> = (0..=MAX_DUCKDB_SUBSEARCH_BRANCHES)
            .map(|_| Command::Join {
                join_type: JoinType::Inner,
                fields: vec!["device.hostname".into()],
                subsearch: Box::new(Query::Search(SearchExpr::Keyword("*".into()))),
                max: 1,
                overwrite: true,
                maxout: None,
                subsearch_dataset: None,
            })
            .collect();
        assert!(extract_duckdb_subsearch_branches(&too_many).is_err());
    }

    #[test]
    fn cross_family_email_process_array_hash_join_semantics() {
        let now_ms = 1_770_000_000_000i64;
        let sha_hit = "sha256_hit_aaaa";
        let md5_hit = "md5_hit_bbbb";
        let sha_multi = "sha256_multi_cccc";

        // Email (4009) segment with multi-hash Dremel array leaves (`file.hashes.value`),
        // an unmatched hash email, and an empty-hash email.
        let email_seg = build_segment(
            "seg_email_4009",
            vec![
                // E1: multi-hash matching P1 on BOTH MD5 and SHA256 -> must emit ONCE (deduped)!
                make_record(
                    1,
                    now_ms - 5_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-gw-1" },
                        "email": { "from": "phish@evil.test" },
                        "file": {
                            "name": "invoice.exe",
                            "hashes": [
                                { "algorithm": "MD5", "value": md5_hit },
                                { "algorithm": "SHA-256", "value": sha_hit }
                            ]
                        }
                    }),
                ),
                // E2: matches 2 distinct Process rows (P2 older, P3 newer) on `sha_multi`
                make_record(
                    2,
                    now_ms - 4_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-gw-2" },
                        "email": { "from": "dropper@evil.test" },
                        "file": {
                            "name": "dropper.exe",
                            "hashes": [
                                { "algorithm": "MD5", "value": "md5_unmatched_e2" },
                                { "algorithm": "SHA-256", "value": sha_multi }
                            ]
                        }
                    }),
                ),
                // E3: unmatched multi-hash email (2 hashes, neither matches -> must collapse to 1 row under Left/Outer)
                make_record(
                    3,
                    now_ms - 3_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-gw-3" },
                        "email": { "from": "benign@corp.test" },
                        "file": {
                            "name": "clean.pdf",
                            "hashes": [
                                { "algorithm": "MD5", "value": "md5_miss_1" },
                                { "algorithm": "SHA-256", "value": "sha_miss_2" }
                            ]
                        }
                    }),
                ),
                // E4: empty / missing hashes -> must NEVER match empty-hash Process row P5!
                make_record(
                    4,
                    now_ms - 2_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-gw-4" },
                        "email": { "from": "noattach@corp.test" }
                    }),
                ),
            ],
        );
        assert!(
            email_seg.footer().stripes[0].arrays.contains_key("file.hashes"),
            "email file.hashes must be Dremel array leaf"
        );

        // Process (1007) segment with matching & unmatched hashes + empty hash row.
        let proc_seg = build_segment(
            "seg_proc_1007",
            vec![
                // P1: has BOTH md5_hit and sha_hit -> tests multi-hash dedup against E1!
                make_record(
                    101,
                    now_ms - 4_500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-p1" },
                        "process": {
                            "name": "invoice.exe",
                            "pid": 4101,
                            "file": {
                                "hashes": [
                                    { "algorithm": "MD5", "value": md5_hit },
                                    { "algorithm": "SHA-256", "value": sha_hit }
                                ]
                            }
                        }
                    }),
                ),
                // P2: older match for sha_multi
                make_record(
                    102,
                    now_ms - 3_500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-p2-old" },
                        "process": {
                            "name": "dropper_old.exe",
                            "pid": 4102,
                            "file": {
                                "hashes": [
                                    { "algorithm": "SHA-256", "value": sha_multi }
                                ]
                            }
                        }
                    }),
                ),
                // P3: newer match for sha_multi
                make_record(
                    103,
                    now_ms - 1_500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-p3-new" },
                        "process": {
                            "name": "dropper_new.exe",
                            "pid": 4103,
                            "file": {
                                "hashes": [
                                    { "algorithm": "SHA-256", "value": sha_multi }
                                ]
                            }
                        }
                    }),
                ),
                // P4: unmatched process with 2 non-matching hashes (should collapse to 1 row under Outer)
                make_record(
                    104,
                    now_ms - 1_000,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-p4-only" },
                        "process": {
                            "name": "notepad.exe",
                            "pid": 4104,
                            "file": {
                                "hashes": [
                                    { "algorithm": "MD5", "value": "md5_p4_only" },
                                    { "algorithm": "SHA-256", "value": "sha_p4_only" }
                                ]
                            }
                        }
                    }),
                ),
                // P5: empty hash process row (must NEVER match E4!)
                make_record(
                    105,
                    now_ms - 500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-p5-empty" },
                        "process": {
                            "name": "idle.exe",
                            "pid": 4105
                        }
                    }),
                ),
            ],
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let rhs_stages = vec![Command::Rename {
            mappings: vec![FieldRename {
                from: "process.file.hashes.value".into(),
                to: "file.hashes.value".into(),
            }],
        }];
        let rhs_ast = simple_query(SearchExpr::Keyword("*".into()), rhs_stages.clone());

        let run_join = |join_type: JoinType, max: usize, overwrite: bool| {
            let lhs_stages = vec![Command::Join {
                join_type,
                fields: vec!["file.hashes.value".into()],
                subsearch: Box::new(rhs_ast.clone()),
                max,
                overwrite,
                maxout: None,
                subsearch_dataset: None,
            }];
            let branches = vec![
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_stages,
                    segments: std::slice::from_ref(&email_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &rhs_stages,
                    segments: std::slice::from_ref(&proc_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ];
            execute_duckdb_pushdown_multi_branch(
                &branches,
                None,
                None,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                false,
                100,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap()
        };

        // 1. INNER + max=1 + overwrite=true:
        //    - E1+P1 emitted ONCE (despite matching on BOTH MD5 & SHA256!), hostname overwritten by `wkstn-p1`
        //    - E2+P3 emitted ONCE (newest RHS wins under max=1), hostname overwritten by `wkstn-p3-new`
        //    - E3, E4, P4, P5 excluded (empty keys E4/P5 never match!)
        let r_inner_max1_ov = run_join(JoinType::Inner, 1, true);
        assert_eq!(r_inner_max1_ov.rows.len(), 2, "rows={:?}", r_inner_max1_ov.rows);
        let e1_row = r_inner_max1_ov
            .rows
            .iter()
            .find(|r| r["email.from"] == json!("phish@evil.test"))
            .expect("E1 matched row");
        assert_eq!(e1_row["process.name"], json!("invoice.exe"));
        assert_eq!(e1_row["process.pid"], json!(4101));
        assert_eq!(e1_row["device.hostname"], json!("wkstn-p1"));
        let e2_row = r_inner_max1_ov
            .rows
            .iter()
            .find(|r| r["email.from"] == json!("dropper@evil.test"))
            .expect("E2 matched row");
        assert_eq!(e2_row["process.name"], json!("dropper_new.exe"));
        assert_eq!(e2_row["device.hostname"], json!("wkstn-p3-new"));

        // 2. INNER + max=1 + overwrite=false: LHS `device.hostname` preserved!
        let r_inner_no_ov = run_join(JoinType::Inner, 1, false);
        assert_eq!(r_inner_no_ov.rows.len(), 2);
        let e1_no_ov = r_inner_no_ov
            .rows
            .iter()
            .find(|r| r["email.from"] == json!("phish@evil.test"))
            .unwrap();
        assert_eq!(e1_no_ov["device.hostname"], json!("mail-gw-1"));
        assert_eq!(e1_no_ov["process.name"], json!("invoice.exe"));

        // 3. INNER + max=2 and max=0: E1 still emitted ONCE (deduped!), E2 emits BOTH P2 and P3 -> 3 rows!
        for max_val in [2usize, 0usize] {
            let r = run_join(JoinType::Inner, max_val, true);
            assert_eq!(
                r.rows.len(),
                3,
                "max={max_val}: E1(1x) + E2(2x) must emit 3 rows, got {:?}",
                r.rows
            );
            let e1_cnt = r
                .rows
                .iter()
                .filter(|row| row["email.from"] == json!("phish@evil.test"))
                .count();
            assert_eq!(e1_cnt, 1, "multi-hash match on MD5+SHA256 must emit ONCE");
            let e2_procs: BTreeSet<&str> = r
                .rows
                .iter()
                .filter(|row| row["email.from"] == json!("dropper@evil.test"))
                .filter_map(|row| row["process.name"].as_str())
                .collect();
            assert_eq!(
                e2_procs,
                BTreeSet::from(["dropper_old.exe", "dropper_new.exe"])
            );
        }

        // 4. LEFT + max=1 + overwrite=false:
        //    - E1+P1 (1x), E2+P3 (1x, NO spurious null-RHS row for E2's unmatched MD5!),
        //    - E3 unmatched (collapsed to 1x!), E4 unmatched (empty key, 1x!) -> 4 rows total!
        let r_left = run_join(JoinType::Left, 1, false);
        assert_eq!(r_left.rows.len(), 4, "left rows={:?}", r_left.rows);
        let e3_left = r_left
            .rows
            .iter()
            .find(|r| r["email.from"] == json!("benign@corp.test"))
            .expect("unmatched E3 preserved");
        assert!(e3_left.get("process.name").is_none());
        let e4_left = r_left
            .rows
            .iter()
            .find(|r| r["email.from"] == json!("noattach@corp.test"))
            .expect("empty-key E4 preserved without matching P5");
        assert!(e4_left.get("process.name").is_none());

        // 5. OUTER + max=0 + overwrite=false:
        //    - Matched: E1+P1 (1x), E2+P2 (1x), E2+P3 (1x)
        //    - Unmatched LHS: E3 (1x), E4 (1x)
        //    - Unmatched RHS: P4 (1x, collapsed from 2 hashes!), P5 (1x, empty key preserved!)
        //    Total = 7 rows!
        let r_outer = run_join(JoinType::Outer, 0, false);
        assert_eq!(r_outer.rows.len(), 7, "outer rows={:?}", r_outer.rows);
        let p4_outer = r_outer
            .rows
            .iter()
            .find(|r| r.get("process.name") == Some(&json!("notepad.exe")))
            .expect("unmatched RHS P4 preserved once");
        assert_eq!(p4_outer["device.hostname"], json!("wkstn-p4-only"));
        assert!(p4_outer.get("email.from").is_none());
        let p5_outer = r_outer
            .rows
            .iter()
            .find(|r| r.get("process.name") == Some(&json!("idle.exe")))
            .expect("unmatched empty-key RHS P5 preserved once");
        assert_eq!(p5_outer["device.hostname"], json!("wkstn-p5-empty"));
        assert!(p5_outer.get("email.from").is_none());
    }

    #[test]
    fn cross_family_in_and_not_in_subsearch_return_values_and_null_safety() {
        let now_ms = 1_770_000_000_000i64;

        let email_seg = build_segment(
            "seg_in_email",
            vec![
                make_record(
                    1,
                    now_ms - 4_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-hit" },
                        "file": {
                            "hashes": [
                                { "algorithm": "MD5", "value": "md5_noise" },
                                { "algorithm": "SHA-256", "value": "sha_bad_1" }
                            ]
                        }
                    }),
                ),
                make_record(
                    2,
                    now_ms - 3_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-clean" },
                        "file": {
                            "hashes": [
                                { "algorithm": "SHA-256", "value": "sha_clean_2" }
                            ]
                        }
                    }),
                ),
                // Missing/empty hash -> NULL-safe `NOT IN` must STILL keep this row!
                make_record(
                    3,
                    now_ms - 2_000,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "mail-empty" }
                    }),
                ),
            ],
        );

        let proc_seg = build_segment(
            "seg_in_proc",
            vec![
                make_record(
                    10,
                    now_ms - 1_500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "process": {
                            "name": "evil.exe",
                            "file": {
                                "hashes": [
                                    { "algorithm": "MD5", "value": "md5_other" },
                                    { "algorithm": "SHA-256", "value": "sha_bad_1" }
                                ]
                            }
                        }
                    }),
                ),
                // Empty hash process row -> must NOT poison `NOT IN` with SQL NULL!
                make_record(
                    11,
                    now_ms - 1_000,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "process": { "name": "nohash.exe" }
                    }),
                ),
            ],
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();

        // 1. `file.hashes.value IN [class_uid=1007 | return $process.file.hashes.value]`
        let ret_sub_ast = simple_query(
            SearchExpr::Keyword("*".into()),
            vec![Command::Return {
                count: 1,
                fields: vec!["$process.file.hashes.value".into()],
            }],
        );
        let lhs_in_stages = vec![Command::Where {
            condition: SearchExpr::InSubsearch {
                field: "file.hashes.value".into(),
                subsearch: Box::new(ret_sub_ast.clone()),
                negated: false,
                subsearch_dataset: None,
            },
        }];
        let specs = extract_duckdb_subsearch_branches(&lhs_in_stages).unwrap();
        assert_eq!(specs.len(), 1);
        assert!(matches!(
            &specs[0].kind,
            SubsearchBranchKind::InSubsearch {
                return_field: Some(rf),
                return_limit: None,
                ..
            } if rf == "process.file.hashes.value"
        ));

        let res_in = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_in_stages,
                    segments: std::slice::from_ref(&email_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: std::slice::from_ref(&proc_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: false,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(res_in.rows.len(), 1, "IN rows={:?}", res_in.rows);
        assert_eq!(res_in.rows[0]["device.hostname"], json!("mail-hit"));

        // 2. `file.hashes.value NOT IN [class_uid=1007 | fields process.file.hashes.value]` (NULL-safe!)
        let fields_stages = vec![Command::Fields {
            fields: vec!["process.file.hashes.value".into()],
            keep: true,
        }];
        let fields_ast = simple_query(SearchExpr::Keyword("*".into()), fields_stages.clone());
        let lhs_not_in_stages = vec![Command::Where {
            condition: SearchExpr::InSubsearch {
                field: "file.hashes.value".into(),
                subsearch: Box::new(fields_ast),
                negated: true,
                subsearch_dataset: None,
            },
        }];
        let res_not_in = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_not_in_stages,
                    segments: std::slice::from_ref(&email_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &fields_stages,
                    segments: std::slice::from_ref(&proc_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: false,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        let not_in_hosts: BTreeSet<&str> = res_not_in
            .rows
            .iter()
            .filter_map(|r| r["device.hostname"].as_str())
            .collect();
        assert_eq!(
            not_in_hosts,
            BTreeSet::from(["mail-clean", "mail-empty"]),
            "NOT IN must be NULL-safe and preserve missing-hash rows"
        );

        // 3. `| stats values(process.file.hashes.value)` unwrapping (>100 distinct values -> ZERO cap!)
        let mut many_proc_recs = Vec::with_capacity(150);
        for i in 0..150u64 {
            many_proc_recs.push(make_record(
                1000 + i,
                now_ms - (i as i64) * 10,
                1007,
                2,
                "edr",
                json!({
                    "class_uid": 1007,
                    "process": {
                        "file": { "hashes": { "value": format!("h_{i:04}") } }
                    }
                }),
            ));
        }
        let many_proc_seg = build_segment("seg_in_many_proc", many_proc_recs);
        let scalar_email_seg = build_segment(
            "seg_in_scalar_email",
            vec![
                make_record(
                    2001,
                    now_ms - 500,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "hit-149" },
                        "file": { "hashes": { "value": "h_0149" } }
                    }),
                ),
                make_record(
                    2002,
                    now_ms - 400,
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "miss-999" },
                        "file": { "hashes": { "value": "h_9999" } }
                    }),
                ),
            ],
        );
        let stats_values_stages = vec![Command::Stats {
            aggregations: vec![Aggregation {
                func: CoreAggFunc::Values,
                field: Some("process.file.hashes.value".into()),
                alias: None,
                condition: None,
                field_expr: None,
            }],
            group_by: None,
        }];
        let stats_values_ast =
            simple_query(SearchExpr::Keyword("*".into()), stats_values_stages.clone());
        let lhs_values_in = vec![Command::Where {
            condition: SearchExpr::InSubsearch {
                field: "file.hashes.value".into(),
                subsearch: Box::new(stats_values_ast),
                negated: false,
                subsearch_dataset: None,
            },
        }];
        let res_values = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_values_in,
                    segments: std::slice::from_ref(&scalar_email_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &stats_values_stages,
                    segments: std::slice::from_ref(&many_proc_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: false,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(
            res_values.rows.len(),
            1,
            "`stats values(f)` unwrap must NOT cap at 100 items, missing `h_0149`: {:?}",
            res_values.rows
        );
        assert_eq!(res_values.rows[0]["device.hostname"], json!("hit-149"));
    }

    #[test]
    fn chained_joins_with_stats_eventstats_sort_head() {
        let now_ms = 1_770_000_000_000i64;

        let seg_email = build_segment(
            "seg_chain_email",
            vec![
                make_record(
                    1,
                    now_ms - 5_000,
                    4009,
                    1,
                    "email",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "host-a" },
                        "file": { "hashes": { "value": "h1" } }
                    }),
                ),
                make_record(
                    2,
                    now_ms - 4_000,
                    4009,
                    1,
                    "email",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "host-a" },
                        "file": { "hashes": { "value": "h2" } }
                    }),
                ),
                make_record(
                    3,
                    now_ms - 3_000,
                    4009,
                    1,
                    "email",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": "host-b" },
                        "file": { "hashes": { "value": "h1" } }
                    }),
                ),
            ],
        );

        let seg_proc = build_segment(
            "seg_chain_proc",
            vec![
                make_record(
                    10,
                    now_ms - 2_000,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "actor": { "user": { "name": "alice" } },
                        "process": {
                            "name": "evil1.exe",
                            "file": { "hashes": { "value": "h1" } }
                        }
                    }),
                ),
                make_record(
                    11,
                    now_ms - 1_500,
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "actor": { "user": { "name": "bob" } },
                        "process": {
                            "name": "evil2.exe",
                            "file": { "hashes": { "value": "h2" } }
                        }
                    }),
                ),
            ],
        );

        let seg_auth = build_segment(
            "seg_chain_auth",
            vec![
                make_record(
                    20,
                    now_ms - 1_000,
                    3002,
                    3,
                    "idp",
                    json!({
                        "class_uid": 3002,
                        "user": { "name": "alice" },
                        "src_endpoint": { "ip": "203.0.113.10" }
                    }),
                ),
                make_record(
                    21,
                    now_ms - 900,
                    3002,
                    3,
                    "idp",
                    json!({
                        "class_uid": 3002,
                        "user": { "name": "bob" },
                        "src_endpoint": { "ip": "203.0.113.20" }
                    }),
                ),
            ],
        );

        let rhs1_stages = vec![Command::Rename {
            mappings: vec![FieldRename {
                from: "process.file.hashes.value".into(),
                to: "file.hashes.value".into(),
            }],
        }];
        let rhs2_stages = vec![Command::Rename {
            mappings: vec![FieldRename {
                from: "user.name".into(),
                to: "actor.user.name".into(),
            }],
        }];
        let rhs1_ast = simple_query(SearchExpr::Keyword("*".into()), rhs1_stages.clone());
        let rhs2_ast = simple_query(SearchExpr::Keyword("*".into()), rhs2_stages.clone());

        let lhs_stages = vec![
            Command::Join {
                join_type: JoinType::Inner,
                fields: vec!["file.hashes.value".into()],
                subsearch: Box::new(rhs1_ast),
                max: 1,
                overwrite: false,
                maxout: None,
                subsearch_dataset: None,
            },
            Command::Join {
                join_type: JoinType::Inner,
                fields: vec!["actor.user.name".into()],
                subsearch: Box::new(rhs2_ast),
                max: 1,
                overwrite: false,
                maxout: None,
                subsearch_dataset: None,
            },
            Command::Stats {
                aggregations: vec![
                    Aggregation {
                        func: CoreAggFunc::Count,
                        field: None,
                        alias: Some("hits".into()),
                        condition: None,
                        field_expr: None,
                    },
                    Aggregation {
                        func: CoreAggFunc::Dc,
                        field: Some("src_endpoint.ip".into()),
                        alias: Some("uniq_ips".into()),
                        condition: None,
                        field_expr: None,
                    },
                ],
                group_by: Some(vec!["device.hostname".into()]),
            },
            Command::EventStats {
                aggregations: vec![Aggregation {
                    func: CoreAggFunc::Dc,
                    field: Some("device.hostname".into()),
                    alias: Some("total_hosts".into()),
                    condition: None,
                    field_expr: None,
                }],
                group_by: None,
            },
            Command::Sort {
                fields: vec![SortField {
                    field: "hits".into(),
                    descending: true,
                }],
                limit: None,
            },
            Command::Head { count: 1 },
        ];

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let res = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_stages,
                    segments: std::slice::from_ref(&seg_email),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: false,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &rhs1_stages,
                    segments: std::slice::from_ref(&seg_proc),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 2,
                    scan_filter: &FilterExpr::True,
                    stages: &rhs2_stages,
                    segments: std::slice::from_ref(&seg_auth),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();

        assert!(res.is_aggregated);
        assert_eq!(res.rows.len(), 1, "head 1 must return 1 row: {:?}", res.rows);
        assert_eq!(res.rows[0]["device.hostname"], json!("host-a"));
        assert_eq!(res.rows[0]["hits"], json!(2));
        assert_eq!(res.rows[0]["uniq_ips"], json!(2));
        assert_eq!(res.rows[0]["total_hosts"], json!(2));
    }

    #[test]
    fn scale_25k_by_25k_cross_family_join_under_tight_32mb_spill_zero_cap() {
        let now_ms = 1_770_000_000_000i64;
        const N: usize = 25_000;

        let lhs_recs: Vec<OcsfRecord> = (0..N)
            .map(|i| {
                make_record(
                    (i + 1) as u64,
                    now_ms - (i as i64),
                    4009,
                    1,
                    "email_gw",
                    json!({
                        "class_uid": 4009,
                        "device": { "hostname": format!("mail-host-{:02}", i % 10) },
                        "file": {
                            "hashes": { "value": format!("sha256_{i:06}") },
                            "name": format!("doc_{i:06}.bin")
                        }
                    }),
                )
            })
            .collect();
        let rhs_recs: Vec<OcsfRecord> = (0..N)
            .map(|i| {
                make_record(
                    (100_000 + i) as u64,
                    now_ms - (i as i64),
                    1007,
                    2,
                    "edr",
                    json!({
                        "class_uid": 1007,
                        "process": {
                            "name": format!("proc_{i:06}.exe"),
                            "pid": (i as i64) + 1,
                            "file": { "hashes": { "value": format!("sha256_{i:06}") } }
                        }
                    }),
                )
            })
            .collect();

        let lhs_seg = build_segment("seg_scale_25k_lhs", lhs_recs);
        let rhs_seg = build_segment("seg_scale_25k_rhs", rhs_recs);

        let rhs_stages = vec![Command::Rename {
            mappings: vec![FieldRename {
                from: "process.file.hashes.value".into(),
                to: "file.hashes.value".into(),
            }],
        }];
        let rhs_ast = simple_query(SearchExpr::Keyword("*".into()), rhs_stages.clone());
        let lhs_stages = vec![
            Command::Join {
                join_type: JoinType::Inner,
                fields: vec!["file.hashes.value".into()],
                subsearch: Box::new(rhs_ast),
                max: 1,
                overwrite: false,
                maxout: None, // Unbounded — ZERO 10k cap!
                subsearch_dataset: None,
            },
            Command::Stats {
                aggregations: vec![
                    Aggregation {
                        func: CoreAggFunc::Count,
                        field: None,
                        alias: Some("matched_rows".into()),
                        condition: None,
                        field_expr: None,
                    },
                    Aggregation {
                        func: CoreAggFunc::Dc,
                        field: Some("process.name".into()),
                        alias: Some("distinct_procs".into()),
                        condition: None,
                        field_expr: None,
                    },
                ],
                group_by: None,
            },
        ];

        let spill_dir = std::env::temp_dir().join(format!(
            "duckdb_join_25k_spill_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&spill_dir).unwrap();
        let cfg = DuckDbConfig {
            memory_limit: "32MB".to_string(),
            temp_directory: Some(spill_dir.clone()),
            ..DuckDbConfig::default()
        };

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let res = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &FilterExpr::True,
                    stages: &lhs_stages,
                    segments: std::slice::from_ref(&lhs_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(4009),
                    is_raw_output: false,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &rhs_stages,
                    segments: std::slice::from_ref(&rhs_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            cfg,
            now_ms,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();

        let _ = std::fs::remove_dir_all(&spill_dir);
        assert_eq!(res.rows.len(), 1);
        assert_eq!(
            res.rows[0]["matched_rows"],
            json!(25_000),
            "25k x 25k join MUST match all 25,000 rows with ZERO 10k cap"
        );
        assert_eq!(res.rows[0]["distinct_procs"], json!(25_000));
    }

    #[test]
    fn cold_only_parquet_list_column_sets_is_array_leaf_true() {
        let mut cold_types = HashMap::new();
        cold_types.insert(
            "file.hashes.value".to_string(),
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
        );
        cold_types.insert(
            "process.file.hashes.value".to_string(),
            DataType::LargeList(Arc::new(Field::new("item", DataType::Utf8, true))),
        );
        cold_types.insert("device.hostname".to_string(), DataType::Utf8);
        cold_types.insert("traffic.bytes".to_string(), DataType::Int64);

        let logical_cols = vec![
            "file.hashes.value".to_string(),
            "process.file.hashes.value".to_string(),
            "device.hostname".to_string(),
            "traffic.bytes".to_string(),
        ];

        // Cold-only window (`segments = &[]`).
        let specs = infer_column_specs(&[], &logical_cols, Some(&cold_types));
        let by_name: HashMap<&str, &ScanColSpec> =
            specs.iter().map(|s| (s.name.as_str(), s)).collect();

        assert!(
            by_name["file.hashes.value"].is_array_leaf,
            "cold-only DataType::List must set is_array_leaf = true"
        );
        assert_eq!(by_name["file.hashes.value"].dtype, DataType::Utf8);
        assert!(
            by_name["process.file.hashes.value"].is_array_leaf,
            "cold-only DataType::LargeList must set is_array_leaf = true"
        );
        assert_eq!(by_name["process.file.hashes.value"].dtype, DataType::Utf8);
        assert!(!by_name["device.hostname"].is_array_leaf);
        assert!(!by_name["traffic.bytes"].is_array_leaf);
        assert_eq!(by_name["traffic.bytes"].dtype, DataType::Int64);
    }

    #[test]
    fn in_and_not_in_subsearch_are_case_insensitive_for_jdoe() {
        use crate::nano_ocsf::adapter::{compile_parsed_query_for_scope, QueryPreprocessMeta};
        use nanosiem_core::query::parse_query;

        let base_ms: i64 = 1_750_000_000_000;
        let auth_seg = build_segment(
            "ci_in_auth",
            vec![
                make_record(
                    1,
                    base_ms + 1_000,
                    3002,
                    1,
                    "okta",
                    json!({ "class_uid": 3002, "user": { "name": "JDoe" }, "device": { "hostname": "h1" } }),
                ),
                make_record(
                    2,
                    base_ms + 2_000,
                    3002,
                    1,
                    "okta",
                    json!({ "class_uid": 3002, "user": { "name": "Alice" }, "device": { "hostname": "h2" } }),
                ),
            ],
        );
        let proc_seg = build_segment(
            "ci_in_proc",
            vec![make_record(
                3,
                base_ms + 3_000,
                1007,
                2,
                "sysmon",
                json!({ "class_uid": 1007, "user": { "name": "jdoe" }, "device": { "hostname": "h1" } }),
            )],
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let cfg = DuckDbConfig::default();

        // 1. `IN [subsearch]`: "JDoe" MUST match "jdoe".
        let ast_in =
            parse_query("class_uid=3002 user.name IN [class_uid=1007 | return user.name]").unwrap();
        let compiled_in = compile_parsed_query_for_scope(
            &ast_in,
            None,
            None,
            base_ms + 10_000,
            Some("logs".into()),
            QueryPreprocessMeta::default(),
            String::new(),
            false,
        )
        .unwrap();
        let res_in = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled_in.plan.scan_filter,
                    stages: &compiled_in.duckdb_stages,
                    segments: &[Arc::clone(&auth_seg)],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: &[Arc::clone(&proc_seg)],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            cfg.clone(),
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(res_in.rows.len(), 1);
        assert_eq!(res_in.rows[0]["user.name"], json!("JDoe"));

        // 2. `NOT IN [subsearch]`: "JDoe" MUST be excluded by "jdoe", leaving only "Alice".
        let ast_not_in =
            parse_query("class_uid=3002 user.name NOT IN [class_uid=1007 | return user.name]")
                .unwrap();
        let compiled_not_in = compile_parsed_query_for_scope(
            &ast_not_in,
            None,
            None,
            base_ms + 10_000,
            Some("logs".into()),
            QueryPreprocessMeta::default(),
            String::new(),
            false,
        )
        .unwrap();
        let res_not_in = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled_not_in.plan.scan_filter,
                    stages: &compiled_not_in.duckdb_stages,
                    segments: &[Arc::clone(&auth_seg)],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: &[Arc::clone(&proc_seg)],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            cfg,
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(res_not_in.rows.len(), 1);
        assert_eq!(res_not_in.rows[0]["user.name"], json!("Alice"));
    }

    #[test]
    fn pre_join_sort_is_preserved_across_join_and_head() {
        use crate::nano_ocsf::adapter::{compile_parsed_query_for_scope, QueryPreprocessMeta};
        use nanosiem_core::query::parse_query;

        let base_ms: i64 = 1_750_000_000_000;
        let lhs_seg = build_segment(
            "sort_join_lhs",
            vec![
                make_record(
                    1,
                    base_ms + 1_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "h1" }, "traffic": { "bytes": 100 } }),
                ),
                make_record(
                    2,
                    base_ms + 2_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "h2" }, "traffic": { "bytes": 900 } }),
                ),
                make_record(
                    3,
                    base_ms + 3_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "h3" }, "traffic": { "bytes": 500 } }),
                ),
                make_record(
                    4,
                    base_ms + 4_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "h4" }, "traffic": { "bytes": 50 } }),
                ),
            ],
        );
        let rhs_seg = build_segment(
            "sort_join_rhs",
            vec![
                make_record(
                    10,
                    base_ms + 1_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "h1" }, "user": { "name": "u1" } }),
                ),
                make_record(
                    11,
                    base_ms + 2_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "h2" }, "user": { "name": "u2" } }),
                ),
                make_record(
                    12,
                    base_ms + 3_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "h3" }, "user": { "name": "u3" } }),
                ),
                make_record(
                    13,
                    base_ms + 4_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "h4" }, "user": { "name": "u4" } }),
                ),
            ],
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let cfg = DuckDbConfig::default();

        for (q, expected_hosts) in [
            (
                "class_uid=1007 | sort -traffic.bytes | join device.hostname [class_uid=3002] | table device.hostname, traffic.bytes, user.name | head 2",
                vec!["h2", "h3"],
            ),
            (
                "class_uid=1007 | sort +traffic.bytes | join device.hostname [class_uid=3002] | table device.hostname, traffic.bytes, user.name | head 2",
                vec!["h4", "h1"],
            ),
        ] {
            let ast = parse_query(q).unwrap();
            let compiled = compile_parsed_query_for_scope(
                &ast,
                None,
                None,
                base_ms + 10_000,
                Some("logs".into()),
                QueryPreprocessMeta::default(),
                String::new(),
                false,
            )
            .unwrap();
            let res = execute_duckdb_pushdown_multi_branch(
                &[
                    DuckDbBranchInput {
                        branch_id: 0,
                        scan_filter: &compiled.plan.scan_filter,
                        stages: &compiled.duckdb_stages,
                        segments: &[Arc::clone(&lhs_seg)],
                        cold_segments: &[],
                        rbac: &rbac,
                        time_range: (None, None),
                        class_uid_hint: Some(1007),
                        is_raw_output: true,
                        required_cols_override: None,
                    },
                    DuckDbBranchInput {
                        branch_id: 1,
                        scan_filter: &FilterExpr::True,
                        stages: &[],
                        segments: &[Arc::clone(&rhs_seg)],
                        cold_segments: &[],
                        rbac: &rbac,
                        time_range: (None, None),
                        class_uid_hint: Some(3002),
                        is_raw_output: true,
                        required_cols_override: None,
                    },
                ],
                None,
                None,
                &scope,
                cfg.clone(),
                base_ms + 10_000,
                false,
                100,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap();
            let got: Vec<&str> = res
                .rows
                .iter()
                .filter_map(|r| r["device.hostname"].as_str())
                .collect();
            assert_eq!(got, expected_hosts, "failed preserving pre-join sort for `{q}`");
            // Internal `__nano_left_ord` column MUST NOT leak into output rows or columns!
            assert!(!res.columns.iter().any(|c| c.starts_with("__nano_")));
            assert!(res.rows.iter().all(|r| r.get("__nano_left_ord").is_none()));
        }
    }

    #[test]
    fn join_maxout_orders_deterministically_and_signals_truncation() {
        use crate::nano_ocsf::adapter::{compile_parsed_query_for_scope, QueryPreprocessMeta};
        use nanosiem_core::query::parse_query;

        let base_ms: i64 = 1_750_000_000_000;
        let lhs_seg = build_segment(
            "maxout_lhs",
            vec![
                make_record(
                    1,
                    base_ms + 1_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "old-host" } }),
                ),
                make_record(
                    2,
                    base_ms + 2_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "mid-host" } }),
                ),
                make_record(
                    3,
                    base_ms + 3_000,
                    1007,
                    1,
                    "sysmon",
                    json!({ "class_uid": 1007, "device": { "hostname": "new-host" } }),
                ),
            ],
        );
        let rhs_seg = build_segment(
            "maxout_rhs",
            vec![
                make_record(
                    10,
                    base_ms + 1_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "old-host" }, "user": { "name": "u-old" } }),
                ),
                make_record(
                    11,
                    base_ms + 2_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "mid-host" }, "user": { "name": "u-mid" } }),
                ),
                make_record(
                    12,
                    base_ms + 3_000,
                    3002,
                    2,
                    "okta",
                    json!({ "class_uid": 3002, "device": { "hostname": "new-host" }, "user": { "name": "u-new" } }),
                ),
            ],
        );

        let ast = parse_query("class_uid=1007 | join type=inner maxout=2 device.hostname [class_uid=3002]").unwrap();
        let compiled = compile_parsed_query_for_scope(
            &ast,
            None,
            None,
            base_ms + 10_000,
            Some("logs".into()),
            QueryPreprocessMeta::default(),
            String::new(),
            false,
        )
        .unwrap();
        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let res = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled.plan.scan_filter,
                    stages: &compiled.duckdb_stages,
                    segments: &[lhs_seg],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: &[rhs_seg],
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(res.maxout_truncated_caps, vec![2]);
        let mut hosts: Vec<&str> = res
            .rows
            .iter()
            .filter_map(|r| r["device.hostname"].as_str())
            .collect();
        hosts.sort();
        assert_eq!(
            hosts,
            vec!["mid-host", "new-host"],
            "maxout=2 must deterministically keep the 2 newest RHS rows by event_time_ms DESC"
        );
    }

    #[test]
    fn join_and_in_subsearch_handle_case_colliding_auditd_columns() {
        use crate::nano_ocsf::adapter::{compile_parsed_query_for_scope, QueryPreprocessMeta};
        use nanosiem_core::query::parse_query;

        let base_ms: i64 = 1_765_000_000_000;
        let auditd_lhs = build_segment(
            "auditd_ci_lhs",
            vec![
                make_record(
                    1,
                    base_ms + 1_000,
                    1007,
                    1,
                    "linux_auditd",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "prod-linux-01" },
                        "process": { "name": "sudo" },
                        "unmapped": {
                            "auid": "1000",
                            "AUID": "opsadmin",
                            "uid": "0",
                            "UID": "root"
                        }
                    }),
                ),
                make_record(
                    2,
                    base_ms + 2_000,
                    1007,
                    1,
                    "linux_auditd",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "prod-linux-02" },
                        "process": { "name": "bash" },
                        "unmapped": {
                            "auid": "1001",
                            "AUID": "deploy",
                            "uid": "1001",
                            "UID": "deploy"
                        }
                    }),
                ),
            ],
        );
        let rhs_seg = build_segment(
            "auditd_ci_rhs",
            vec![
                make_record(
                    10,
                    base_ms + 1_500,
                    3002,
                    2,
                    "okta",
                    json!({
                        "class_uid": 3002,
                        "device": { "hostname": "prod-linux-01" },
                        "user": { "name": "opsadmin" },
                        "unmapped": {
                            "auid": "1000",
                            "AUID": "opsadmin",
                            "department": "sre"
                        }
                    }),
                ),
                make_record(
                    11,
                    base_ms + 1_600,
                    3002,
                    2,
                    "okta",
                    json!({
                        "class_uid": 3002,
                        "device": { "hostname": "prod-linux-99" },
                        "user": { "name": "other" },
                        "unmapped": {
                            "auid": "1099",
                            "AUID": "other",
                            "department": "eng"
                        }
                    }),
                ),
            ],
        );
        assert!(
            auditd_lhs.scalar_columns().iter().any(|c| c == "unmapped.auid")
                && auditd_lhs.scalar_columns().iter().any(|c| c == "unmapped.AUID"),
            "LHS segment must shred BOTH unmapped.auid and unmapped.AUID into scalar_columns: {:?}",
            auditd_lhs.scalar_columns()
        );
        assert!(
            rhs_seg.scalar_columns().iter().any(|c| c == "unmapped.auid")
                && rhs_seg.scalar_columns().iter().any(|c| c == "unmapped.AUID")
                && rhs_seg.scalar_columns().iter().any(|c| c == "unmapped.department"),
            "RHS segment must shred unmapped.auid, unmapped.AUID, and unmapped.department: {:?}",
            rhs_seg.scalar_columns()
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();

        // 1. Lookup-style `| join` where BOTH LHS and RHS carry `unmapped.auid` + `unmapped.AUID`
        //    (plus `unmapped.uid` + `unmapped.UID`) streaming through `ocsf_stream_arrow`.
        let ast = parse_query(
            "class_uid=1007 | join type=left device.hostname [class_uid=3002]",
        )
        .unwrap();
        let compiled = compile_parsed_query_for_scope(
            &ast,
            None,
            None,
            base_ms + 10_000,
            Some("logs".into()),
            QueryPreprocessMeta::default(),
            String::new(),
            false,
        )
        .unwrap();
        let res = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled.plan.scan_filter,
                    stages: &compiled.duckdb_stages,
                    segments: std::slice::from_ref(&auditd_lhs),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: std::slice::from_ref(&rhs_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("join over auditd segments with unmapped.auid + unmapped.AUID must not fail with Binder Error");
        assert_eq!(res.rows.len(), 2);
        let row1 = res
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "prod-linux-01")
            .expect("prod-linux-01 row");
        assert_eq!(row1["unmapped.auid"], json!("1000"));
        assert_eq!(row1["unmapped.AUID"], json!("opsadmin"));
        assert_eq!(row1["unmapped.uid"], json!("0"));
        assert_eq!(row1["unmapped.UID"], json!("root"));
        assert_eq!(row1["unmapped.department"], json!("sre"));

        // 2. Post-join `| where unmapped.AUID="opsadmin"` accurately targets the uppercase column.
        let ast_where = parse_query(
            r#"class_uid=1007 | join type=left device.hostname [class_uid=3002] | where unmapped.AUID="opsadmin""#,
        )
        .unwrap();
        let compiled_where = compile_parsed_query_for_scope(
            &ast_where,
            None,
            None,
            base_ms + 10_000,
            Some("logs".into()),
            QueryPreprocessMeta::default(),
            String::new(),
            false,
        )
        .unwrap();
        let res_where = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled_where.plan.scan_filter,
                    stages: &compiled_where.duckdb_stages,
                    segments: std::slice::from_ref(&auditd_lhs),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: std::slice::from_ref(&rhs_seg),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("post-join where on unmapped.AUID must succeed");
        assert_eq!(res_where.rows.len(), 1);
        assert_eq!(res_where.rows[0]["unmapped.auid"], json!("1000"));
        assert_eq!(res_where.rows[0]["unmapped.AUID"], json!("opsadmin"));

        // 3. Cross-branch case collision: LHS has ONLY `unmapped.auid`, RHS has ONLY `unmapped.AUID`
        //    (>= 2 rows per segment so both are shredded scalar columns!).
        let lhs_lower_only = build_segment(
            "auditd_ci_lhs_lower",
            vec![
                make_record(
                    20,
                    base_ms + 3_000,
                    1007,
                    1,
                    "linux_auditd",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "prod-linux-03" },
                        "unmapped": { "auid": "2000" }
                    }),
                ),
                make_record(
                    22,
                    base_ms + 3_100,
                    1007,
                    1,
                    "linux_auditd",
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "prod-linux-04" },
                        "unmapped": { "auid": "2001" }
                    }),
                ),
            ],
        );
        let rhs_upper_only = build_segment(
            "auditd_ci_rhs_upper",
            vec![
                make_record(
                    21,
                    base_ms + 3_500,
                    3002,
                    2,
                    "okta",
                    json!({
                        "class_uid": 3002,
                        "device": { "hostname": "prod-linux-03" },
                        "unmapped": { "AUID": "secops" }
                    }),
                ),
                make_record(
                    23,
                    base_ms + 3_600,
                    3002,
                    2,
                    "okta",
                    json!({
                        "class_uid": 3002,
                        "device": { "hostname": "prod-linux-04" },
                        "unmapped": { "AUID": "netops" }
                    }),
                ),
            ],
        );
        assert!(lhs_lower_only.scalar_columns().iter().any(|c| c == "unmapped.auid"));
        assert!(rhs_upper_only.scalar_columns().iter().any(|c| c == "unmapped.AUID"));
        let res_cross = execute_duckdb_pushdown_multi_branch(
            &[
                DuckDbBranchInput {
                    branch_id: 0,
                    scan_filter: &compiled.plan.scan_filter,
                    stages: &compiled.duckdb_stages,
                    segments: std::slice::from_ref(&lhs_lower_only),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(1007),
                    is_raw_output: true,
                    required_cols_override: None,
                },
                DuckDbBranchInput {
                    branch_id: 1,
                    scan_filter: &FilterExpr::True,
                    stages: &[],
                    segments: std::slice::from_ref(&rhs_upper_only),
                    cold_segments: &[],
                    rbac: &rbac,
                    time_range: (None, None),
                    class_uid_hint: Some(3002),
                    is_raw_output: true,
                    required_cols_override: None,
                },
            ],
            None,
            None,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("cross-branch unmapped.auid vs unmapped.AUID join must succeed cleanly");
        assert_eq!(res_cross.rows.len(), 2);
        let r3 = res_cross
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "prod-linux-03")
            .expect("prod-linux-03 row");
        assert_eq!(r3["unmapped.auid"], json!("2000"));
        assert_eq!(r3["unmapped.AUID"], json!("secops"));
    }
}

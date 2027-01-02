// SPDX-License-Identifier: AGPL-3.0-or-later

use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::lateral_graph::{build_lateral_graph_payload, LateralRiskContext, RawEvent};
use super::*;
use crate::auth::ScopeSet;
use crate::query::{LateralMethod, LateralSeedType};
use crate::search::query_processing::LateralCommandInfo;

/// Canonical (UDM-semantic) field names selected for lateral-movement events,
/// in projection order. The physical SELECT projection is built per the active
/// schema profile by [`SearchService::lateral_columns`], which resolves each
/// name to its physical column and aliases it back to the canonical name so
/// `extract_edge` (which reads canonical JSON keys) works across UDM and OCSF.
/// Fields the active schema does not map are skipped (NAN-1241).
const LATERAL_FIELDS: &[&str] = &[
    "timestamp",
    "source_type",
    "user",
    "src_ip",
    "dest_ip",
    "src_host",
    "dest_host",
    "src_port",
    "dest_port",
    "protocol",
    "auth_type",
    "auth_result",
    "session_id",
    "process_name",
    "process_path",
    "action",
    "category",
];

impl SearchService {
    /// Build the lateral-movement SELECT projection for the active schema profile.
    ///
    /// Each canonical field in [`LATERAL_FIELDS`] is resolved via `udm_column_sql`
    /// and aliased back to the canonical name (`col AS canonical`). For the UDM
    /// profile every field resolves to its own column, so the projection is
    /// byte-equivalent to the old const (modulo the seam's uniform reserved-word
    /// quoting) and the rows are byte-identical. Fields the schema does not map
    /// (`udm_column_sql` → `None`) are skipped so no unknown column is referenced.
    ///
    /// NAN-1892: `source_type` is the one exception. The hop WHERE (auth predicate
    /// + per-source RBAC gate) references `lower(source_type)` against the
    /// OPERATIONAL String column ([`LateralPredicateColumns::resolve`], NAN-1887).
    /// If we project `udm_column_sql("source_type") AS source_type` — which under
    /// OCSF is `class_uid AS source_type` (a `UInt32`) — ClickHouse binds the WHERE's
    /// bare `source_type` to that SELECT ALIAS, not the physical column, so
    /// `lower(class_uid)` errors (Code 43). Resolve it via `column_sql` (the physical
    /// `resolve()` path → operational `source_type` String) so projection and
    /// predicate agree on ONE column and the alias no longer shadows a different
    /// type. This also makes OCSF's lateral output `source_type` the operational
    /// log-type name (parity with UDM) instead of a bare class number. UDM: both
    /// resolvers return `source_type`, so byte-identical.
    fn lateral_columns(&self) -> String {
        build_lateral_columns(self.active_profile.as_ref())
    }

    /// Build lateral movement view by tracing hop-by-hop movement paths.
    ///
    /// This method:
    /// 1. Extracts the seed entity (user or host) from initial results
    /// 2. Iteratively expands hops via BFS, querying auth, network, and process events
    /// 3. Builds structured output rows with hop tracking
    /// 4. Returns results with `_display_type: "lateral"` metadata
    ///
    /// NAN-1797/NAN-1799: the hop expansion issues FRESH secondary queries
    /// against the logs table that do NOT inherit the base query's injected
    /// source-scope gate, so the caller's `ScopeSet` is threaded down here and
    /// its deny-set exclusion is appended to every secondary query's WHERE
    /// (see [`source_scope_bound_predicate`]). An empty deny set emits nothing
    /// (byte-identical SQL to the pre-scoping form).
    pub(crate) async fn build_lateral_view(
        &self,
        results: Vec<serde_json::Value>,
        lateral_info: &LateralCommandInfo,
        time_range: &TimeRange,
        scope: &ScopeSet,
    ) -> Result<Vec<serde_json::Value>, SearchError> {
        let start_time = std::time::Instant::now();

        let clickhouse = match &self.ch_client {
            Some(ch) => ch,
            None => {
                return Err(SearchError::SqlGenError(
                    "ClickHouse required for lateral movement analysis".into(),
                ))
            }
        };

        // Step 1: Extract seed entity from initial results or query context
        let (seed_field, seed_value) = self.detect_lateral_seed(&results, lateral_info)?;
        // NAN-3077: a progressive caller (`x-nano-progressive-views: 1`) gets a
        // pending marker at once; the hops run on `/api/search/stream`, which
        // paints the cumulative graph after each one.
        if crate::search::streaming::DEFER_LATERAL_VIEW
            .try_with(|defer| *defer)
            .unwrap_or(false)
        {
            let method_names: Vec<&str> =
                lateral_info.methods.iter().map(|m| m.as_str()).collect();
            return Ok(vec![json!({
                "_display_type": "lateral",
                "_lateral_pending": true,
                "_lateral_trace_id": uuid::Uuid::now_v7(),
                "_lateral_time_range": {
                    "start": time_range.start,
                    "end": time_range.end,
                },
                "_lateral_config": {
                    "seed_field": seed_field,
                    "seed_value": seed_value,
                    "max_hops": lateral_info.max_hops,
                    "methods": method_names,
                },
            })]);
        }
        let view_sink = crate::search::streaming::LATERAL_VIEW_SINK
            .try_with(Clone::clone)
            .ok();
        tracing::info!(
            "Lateral movement trace: seed {}={}, max_hops={}, methods={:?}",
            seed_field,
            seed_value,
            lateral_info.max_hops,
            lateral_info.methods
        );

        let logs_table = self
            .table_names
            .read(Self::logs_table_key(self.active_profile.as_ref()));
        let lateral_columns = self.lateral_columns();
        let start_str = crate::sql_hygiene::format_ch_bound_micros(&time_range.start).to_string();
        let end_str = crate::sql_hygiene::format_ch_bound_micros(&time_range.end).to_string();

        // Resolve the physical columns the hop predicates reference through the
        // active schema profile (NAN-1241). Under UDM each resolves to its own name
        // (byte-identical to the previous hardcodes modulo reserved-word quoting);
        // under OCSF they resolve to the promoted columns. A field the schema does
        // not map (`udm_column_sql` → None) yields `None`, and the predicate terms
        // that depend on it are dropped so no unknown column is referenced.
        let profile = self.active_profile.as_ref();
        let cols = LateralPredicateColumns::resolve(profile);

        // NAN-1797: render the caller's deny-set once; appended to every
        // secondary hop query's WHERE below (NAN-5793: bound, never inline). `None` (unrestricted) emits
        // byte-identical SQL to the pre-scoping form.
        let scope_predicate = source_scope_bound_predicate(&cols.source_type, scope.deny_set());

        // Step 2: BFS hop expansion
        let mut all_edges: Vec<LateralEdge> = Vec::new();
        let mut visited_hosts: HashSet<String> = HashSet::new();
        let mut frontier_hosts: HashSet<String> = HashSet::new();
        let mut seed_user: Option<String> = None;

        // Initialize frontier based on seed type. Host/IP seeds get FQDN-
        // stripped so `src_host="WS-SALES-002.corp.local"` and
        // `src_host="WS-SALES-002"` converge on the same frontier.
        match seed_field.as_str() {
            "user" => {
                seed_user = Some(seed_value.clone());
                // For user seeds, we first find hosts the user has been on
            }
            "src_ip" | "dest_ip" => {
                frontier_hosts.insert(seed_value.to_lowercase());
            }
            _ => {
                frontier_hosts.insert(normalize_host_for_compare(&seed_value));
            }
        }

        let deep_scan = self.allow_deep_scan;
        let max_events_per_hop = super::deep_scan::lateral_max_events_per_hop(deep_scan);
        let max_lateral_edges = super::deep_scan::lateral_max_edges(deep_scan);

        let mut edges_truncated = false;
        let mut hop_events_truncated = false;
        for hop in 0..lateral_info.max_hops {
            if edges_truncated {
                break;
            }
            let mut hop_edges: Vec<LateralEdge> = Vec::new();

            // Build the parameterized WHERE clause for this hop
            // For user-seeded queries, ALL hops stay user-scoped so we only trace
            // that user's activity (not unrelated traffic on the same destinations).
            // For host-seeded queries, hops expand via the BFS frontier.
            let (entity_clause, entity_binds) = if let Some(ref user) = seed_user {
                (
                    format!("lower({}) = lower(?)", cols.user),
                    vec![user.clone()],
                )
            } else if frontier_hosts.is_empty() {
                break;
            } else {
                build_host_clause(&frontier_hosts, &cols)
            };

            // Build bind values: timestamp range + entity clause binds
            let mut base_binds = vec![start_str.clone(), end_str.clone()];
            base_binds.extend(entity_binds.iter().cloned());

            // Query each method type
            if lateral_info.methods.contains(&LateralMethod::Auth) {
                let auth_where = cols.auth_where();
                let auth_sql = build_hop_sql_with_limit(
                    &lateral_columns,
                    &logs_table,
                    &entity_clause,
                    &auth_where,
                    scope_predicate.as_deref(),
                    max_events_per_hop,
                );

                let events = self
                    .execute_lateral_query(clickhouse, &auth_sql, &base_binds, scope.deny_set())
                    .await?;
                if events.len() >= max_events_per_hop {
                    hop_events_truncated = true;
                }
                for event in events {
                    if let Some(edge) = extract_edge(&event, hop, "auth") {
                        hop_edges.push(edge);
                    }
                }
            }

            if lateral_info.methods.contains(&LateralMethod::Network) {
                // For user-seeded hop 0, network connections (SMB, DCOM, etc.) are often
                // attributed to SYSTEM rather than the actual user (e.g. the kernel's System
                // process handles SMB). So we also query by src_ip from hosts already discovered
                // via auth edges in this hop.
                let network_binds;
                let network_clause;
                if seed_user.is_some() {
                    let mut discovered_ips: HashSet<String> = HashSet::new();
                    for edge in &hop_edges {
                        if !edge.src_ip.is_empty() {
                            discovered_ips.insert(edge.src_ip.to_lowercase());
                        }
                    }
                    if !discovered_ips.is_empty() {
                        let mut combined_hosts = frontier_hosts.clone();
                        combined_hosts.extend(discovered_ips);
                        let (clause, binds) = build_host_clause(&combined_hosts, &cols);
                        // Use combined clause: original user clause OR host-based clause
                        network_clause = format!("({entity_clause}) OR ({clause})");
                        let mut nb = vec![start_str.clone(), end_str.clone()];
                        nb.extend(entity_binds.iter().cloned());
                        nb.extend(binds);
                        network_binds = nb;
                    } else {
                        network_clause = entity_clause.clone();
                        network_binds = base_binds.clone();
                    }
                } else {
                    network_clause = entity_clause.clone();
                    network_binds = base_binds.clone();
                };

                // Focus on lateral movement ports: RDP (3389), SSH (22), SMB (445), WinRM (5985/5986)
                let network_where = cols.network_where();
                let network_sql = build_hop_sql_with_limit(
                    &lateral_columns,
                    &logs_table,
                    &network_clause,
                    &network_where,
                    scope_predicate.as_deref(),
                    max_events_per_hop,
                );

                let events = self
                    .execute_lateral_query(clickhouse, &network_sql, &network_binds, scope.deny_set())
                    .await?;
                if events.len() >= max_events_per_hop {
                    hop_events_truncated = true;
                }
                for event in events {
                    if let Some(edge) = extract_edge(&event, hop, "network") {
                        hop_edges.push(edge);
                    }
                }
            }

            // The schema has no `process_name` column under OCSF → no remote-exec
            // edges are derivable, so skip the process method entirely for that
            // schema (`process_where()` returns None). UDM always yields a clause.
            if lateral_info.methods.contains(&LateralMethod::Process) {
                if let Some(process_where) = cols.process_where() {
                    // Look for remote execution tools — require a destination to filter
                    // out local process executions (svchost, wermgr, etc.) that aren't
                    // lateral movement.
                    let process_sql = build_hop_sql_with_limit(
                        &lateral_columns,
                        &logs_table,
                        &entity_clause,
                        &process_where,
                        scope_predicate.as_deref(),
                        max_events_per_hop,
                    );

                    let events = self
                        .execute_lateral_query(clickhouse, &process_sql, &base_binds, scope.deny_set())
                        .await?;
                    if events.len() >= max_events_per_hop {
                        hop_events_truncated = true;
                    }
                    for event in events {
                        if let Some(edge) = extract_edge(&event, hop, "process") {
                            hop_edges.push(edge);
                        }
                    }
                }
            }

            if hop_edges.is_empty() {
                break;
            }

            // Extract new hosts for next hop frontier — normalize FQDN →
            // short name so mixed-source traffic (chain events in FQDN,
            // ambient events in short form) lands on the same frontier key.
            let mut new_frontier: HashSet<String> = HashSet::new();
            for edge in &hop_edges {
                let dest = normalize_host_for_compare(&edge.dest_host);
                if !dest.is_empty() && !visited_hosts.contains(&dest) {
                    new_frontier.insert(dest);
                }
                let dest_ip = edge.dest_ip.to_lowercase();
                if !dest_ip.is_empty() && !visited_hosts.contains(&dest_ip) {
                    new_frontier.insert(dest_ip);
                }
            }

            // Update visited and frontier
            visited_hosts.extend(frontier_hosts.drain());
            // For user first hop, add all discovered source hosts to visited
            if hop == 0 && seed_user.is_some() {
                for edge in &hop_edges {
                    let src = normalize_host_for_compare(&edge.src_host);
                    if !src.is_empty() {
                        visited_hosts.insert(src);
                    }
                }
            }
            frontier_hosts = new_frontier;

            all_edges.extend(hop_edges);
            // NAN-4928 review P1: a cumulative edge cap across hops, so a
            // maximal trace cannot grow without bound; the graph says so.
            if all_edges.len() >= max_lateral_edges {
                all_edges.truncate(max_lateral_edges);
                edges_truncated = true;
            }

            // NAN-3077: paint the cumulative graph after each hop. Snapshots
            // skip hostname resolution; the final one below carries it.
            if let Some(sink) = &view_sink {
                let mut snapshot = all_edges.clone();
                snapshot.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
                let snapshot = dedup_edges(snapshot);
                let mut rows = self
                    .lateral_output(
                        snapshot,
                        &seed_field,
                        &seed_value,
                        lateral_info,
                        scope,
                        start_time,
                    )
                    .await;
                rows.truncate(1);
                sink.send(crate::search::streaming::SearchStreamEvent::ViewUpdate {
                    view: "lateral".to_string(),
                    rows,
                    completed_hops: (hop + 1) as usize,
                    complete: false,
                })
                .await
                .map_err(|_| SearchError::Cancelled)?;
            }
        }

        // Step 3: Deduplicate edges (same src->dest->method within same minute)
        all_edges.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        let mut deduped_edges = dedup_edges(all_edges);

        // Step 3.5: Identity resolution — resolve dest_ip → dest_host (and src_ip → src_host)
        // for edges missing hostname information
        self.resolve_lateral_hostnames(clickhouse, &mut deduped_edges, scope)
            .await;

        // Step 4: Build output
        let total_edges = deduped_edges.len();
        let mut output = self
            .lateral_output(
                deduped_edges,
                &seed_field,
                &seed_value,
                lateral_info,
                scope,
                start_time,
            )
            .await;
        if edges_truncated || hop_events_truncated {
            if let Some(row) = output.first_mut().and_then(|r| r.as_object_mut()) {
                row.insert("_lateral_truncated".into(), json!(true));
                if let Some(config) = row
                    .get_mut("_lateral_config")
                    .and_then(|config| config.as_object_mut())
                {
                    if edges_truncated {
                        config.insert("edges_truncated".into(), json!(true));
                    }
                    if hop_events_truncated {
                        config.insert("hop_events_truncated".into(), json!(true));
                    }
                    config.insert("max_edges".into(), json!(max_lateral_edges));
                    config.insert("max_events_per_hop".into(), json!(max_events_per_hop));
                }
                if let Some(summary) = row
                    .get_mut("_lateral_graph")
                    .and_then(|g| g.as_object_mut())
                    .and_then(|g| g.get_mut("summary"))
                    .and_then(|s| s.as_object_mut())
                {
                    summary.insert("truncated".into(), json!(true));
                }
            }
        }
        if let Some(sink) = &view_sink {
            let _ = sink
                .send(crate::search::streaming::SearchStreamEvent::ViewUpdate {
                    view: "lateral".to_string(),
                    rows: output.iter().take(1).cloned().collect(),
                    completed_hops: lateral_info.max_hops as usize,
                    complete: true,
                })
                .await;
        }

        tracing::info!(
            "Lateral movement trace completed: {} edges, {} hosts visited, took {}ms",
            total_edges,
            visited_hosts.len(),
            start_time.elapsed().as_millis()
        );

        Ok(output)
    }

    /// Detect the seed entity for lateral movement tracing
    /// The `| lateral` result rows for `deduped_edges`: one metadata row
    /// (`_lateral_config` + `_lateral_graph`) followed by one row per edge.
    /// Shared by the final answer and the NAN-3077 per-hop snapshots.
    async fn lateral_output(
        &self,
        deduped_edges: Vec<LateralEdge>,
        seed_field: &str,
        seed_value: &str,
        lateral_info: &LateralCommandInfo,
        scope: &ScopeSet,
        start_time: std::time::Instant,
    ) -> Vec<serde_json::Value> {
        let total_edges = deduped_edges.len();
        let mut output: Vec<serde_json::Value> = Vec::with_capacity(total_edges + 1);

        // Count unique hosts
        let unique_host_count = {
            let mut hosts: HashSet<&str> = HashSet::new();
            for e in &deduped_edges {
                if !e.src_host.is_empty() {
                    hosts.insert(&e.src_host);
                }
                if !e.dest_host.is_empty() {
                    hosts.insert(&e.dest_host);
                }
            }
            hosts.len()
        };
        let method_names: Vec<&str> = lateral_info.methods.iter().map(|m| m.as_str()).collect();

        // Build the rich graph payload (nodes / edges / critical-path / evidence
        // / summary) consumed by the redesigned `| lateral` view (NAN-396).
        let raw_events: Vec<RawEvent> = deduped_edges
            .iter()
            .map(|e| RawEvent {
                timestamp: e.timestamp.clone(),
                user: e.user.clone(),
                src_host: e.src_host.clone(),
                dest_host: e.dest_host.clone(),
                src_ip: e.src_ip.clone(),
                dest_ip: e.dest_ip.clone(),
                dest_port: e.dest_port.clone(),
                method: e.method.clone(),
                method_detail: e.method_detail.clone(),
                process_name: e.process_name.clone(),
                auth_type: e.auth_type.clone(),
                auth_result: e.auth_result.clone(),
            })
            .collect();
        // NAN-1798 P4: the node-band risk fan-out is ClickHouse-backed — the
        // same findings source and decay/cleared config (cached provider) the
        // Risk page binds, replacing the retired PG sweep-snapshot read.
        let risk_ctx = LateralRiskContext {
            ch_client: self.ch_client.as_ref(),
            findings_source: crate::risk::clickhouse_sql::RiskFindingsSource::resolve(
                self.table_names.is_clustered(),
            )
            .with_source_scope(scope),
            config: self.risk_query_config.resolve_for_scope(scope).await,
        };
        let graph_payload =
            build_lateral_graph_payload(&raw_events, seed_field, seed_value, &risk_ctx).await;

        // First row is metadata
        output.push(json!({
            "_display_type": "lateral",
            "_lateral_config": {
                "seed_field": seed_field,
                "seed_value": seed_value,
                "max_hops": lateral_info.max_hops,
                "methods": method_names,
                "total_edges": total_edges,
                "unique_hosts": unique_host_count,
                "elapsed_ms": start_time.elapsed().as_millis(),
            },
            "_lateral_graph": graph_payload,
        }));

        // Remaining rows are lateral movement edges
        for edge in deduped_edges {
            output.push(json!({
                "timestamp": edge.timestamp,
                "user": edge.user,
                "src_host": edge.src_host,
                "dest_host": edge.dest_host,
                "src_ip": edge.src_ip,
                "dest_ip": edge.dest_ip,
                "src_port": edge.src_port,
                "dest_port": edge.dest_port,
                "method": edge.method,
                "method_detail": edge.method_detail,
                "hop_number": edge.hop_number,
                "process_name": edge.process_name,
                "auth_type": edge.auth_type,
                "auth_result": edge.auth_result,
                "source_type": edge.source_type,
            }));
        }
        output
    }

    fn detect_lateral_seed(
        &self,
        results: &[serde_json::Value],
        lateral_info: &LateralCommandInfo,
    ) -> Result<(String, String), SearchError> {
        // Distinguish "your base search returned nothing" from "results came
        // back but the seed field wasn't populated" — analysts hit this and
        // assumed it was a syntax problem.
        if results.is_empty() {
            return Err(SearchError::ParseError(
                "Lateral: your base search returned no events in this time range, so there's nothing to seed the graph from. Widen your time range or check your filter — `| lateral` extracts its seed entity from the upstream rows."
                    .into(),
            ));
        }

        // Result rows are JSONEachRow with FLAT keys = the physical column names.
        // Under OCSF those are the promoted dotted names (src_endpoint.ip, user.name),
        // not the UDM tokens (src_ip, user) we auto-detect on, so resolve each UDM
        // field to its physical result-key(s) before the lookup. resolve() alone
        // returns only the class-split PRIMARY (`src_endpoint.hostname`), which is
        // empty on endpoint/sysmon events — their host lives in the FALLBACK
        // (`device.hostname`) and their user in `actor.user.name`, so `* | lateral`
        // found no seed on OCSF endpoint data (NAN-1348). Try the class-spanning
        // UNIFIED column first (materialized coalesce of primary+fallback, present
        // in result rows), then the resolved primary, then the raw name. UDM is
        // byte-identical: no class splits, resolve() returns the same name.
        let profile = self.active_profile.as_ref();
        let lookup = |udm: &str| -> Option<String> {
            lateral_seed_keys(profile, udm)
                .iter()
                .find_map(|key| extract_field_value(results, key))
        };

        // If entity_field is specified, use it directly
        if let Some(ref field) = lateral_info.entity_field {
            if let Some(value) = lookup(field) {
                return Ok((field.clone(), value));
            }
            return Err(SearchError::ParseError(format!(
                "Lateral: no value found for entity field '{}' across {} returned events. Either none of those events populate '{}', or the field name is misspelled.",
                field,
                results.len(),
                field,
            )));
        }

        // Auto-detect based on seed_type. For Auto, prefer host/ip over user
        // — if the user's base search filtered on a host (e.g. `src_host=X`),
        // they want the graph rooted there, not on a downstream user. User
        // seeds are still reachable via `| lateral seed=user` or when no
        // host fields are populated on the initial result set.
        let fields_to_try = match lateral_info.seed_type {
            LateralSeedType::User => vec!["user", "dest_user"],
            LateralSeedType::Host => vec!["src_host", "dest_host", "src_ip", "dest_ip"],
            LateralSeedType::Auto => vec!["src_host", "dest_host", "src_ip", "dest_ip", "user"],
        };

        for &field in &fields_to_try {
            if let Some(value) = lookup(field) {
                return Ok((field.to_string(), value));
            }
        }

        Err(SearchError::ParseError(format!(
            "Lateral: {} events returned but none populate any of {:?}. Use `entity=<field>` to point at a specific column, or `seed=user` / `seed=host` to switch the auto-detect priority.",
            results.len(),
            fields_to_try,
        )))
    }

    /// Execute a ClickHouse query with bind parameters and return parsed JSON rows
    ///
    /// NAN-1429 sweep: errors propagate — the old version treated a mid-stream
    /// ClickHouse error as EOF, silently truncating the edge set and producing
    /// an incomplete movement graph with no warning.
    async fn execute_lateral_query(
        &self,
        clickhouse: &clickhouse::Client,
        sql: &str,
        bind_values: &[String],
        deny_set: &BTreeSet<String>,
    ) -> Result<Vec<serde_json::Value>, SearchError> {
        // NAN-5793: the scope predicate references the bound deny parameter.
        let mut query = bind_source_scope(clickhouse.query(sql), deny_set);
        for val in bind_values {
            query = query.bind(val);
        }
        let mut cursor = query.fetch_bytes("JSONEachRow").map_err(|e| {
            tracing::warn!("Lateral query failed to start: {}", e);
            crate::search::search_error_from_error(&e)
        })?;

        let mut response_bytes = Vec::new();
        loop {
            match cursor.next().await {
                Ok(Some(chunk)) => {
                    // NAN-4928 review P1: charge the view's memory ledger before
                    // buffering (every hop query reads up to 10,000 wide rows).
                    crate::search::view_memory::charge_wire_bytes(chunk.len() as u64).await?;
                    response_bytes.extend_from_slice(&chunk)
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!("Lateral query failed mid-stream: {}", e);
                    return Err(crate::search::search_error_from_error(&e));
                }
            }
        }

        let response_str = crate::db::clickhouse_transport::decode_response_text(response_bytes, "lateral");
        Ok(response_str
            .lines()
            .filter(|line| !line.is_empty())
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect())
    }

    /// Batch-resolve IP addresses to hostnames using identity_observations.
    /// Fills in empty src_host/dest_host fields where possible.
    async fn resolve_lateral_hostnames(
        &self,
        clickhouse: &clickhouse::Client,
        edges: &mut [LateralEdge],
        scope: &ScopeSet,
    ) {
        // Collect all IPs that need resolution (where hostname is empty)
        let mut ips_to_resolve: HashSet<String> = HashSet::new();
        for edge in edges.iter() {
            if edge.src_host.is_empty() && !edge.src_ip.is_empty() {
                ips_to_resolve.insert(edge.src_ip.clone());
            }
            if edge.dest_host.is_empty() && !edge.dest_ip.is_empty() {
                ips_to_resolve.insert(edge.dest_ip.clone());
            }
        }

        if ips_to_resolve.is_empty() {
            return;
        }

        // Batch query identity_observations for all IPs at once
        let ip_vec: Vec<String> = ips_to_resolve.into_iter().collect();
        let placeholders = vec!["?"; ip_vec.len()].join(",");

        let identity_table = self.table_names.read("identity_observations");
        // NAN-2009 (F24): gate the identity_observations read by the caller's
        // source-scope deny-set (see `lateral_hostname_resolution_sql`).
        let sql = lateral_hostname_resolution_sql(&identity_table, &placeholders, scope.deny_set());

        let mut ip_to_hostname: HashMap<String, String> = HashMap::new();
        // Hostname resolution is best-effort enrichment — degrade gracefully
        // on error (already logged inside execute_lateral_query).
        let rows = self
            .execute_lateral_query(clickhouse, &sql, &ip_vec, scope.deny_set())
            .await
            .unwrap_or_default();
        for row in rows {
            let ip = get_str(&row, "ip");
            let hostname = get_str(&row, "hostname");
            if !ip.is_empty() && !hostname.is_empty() {
                ip_to_hostname.insert(ip, hostname);
            }
        }

        if ip_to_hostname.is_empty() {
            return;
        }

        tracing::debug!(
            "Lateral identity resolution: resolved {} IPs to hostnames",
            ip_to_hostname.len()
        );

        // Apply resolved hostnames to edges
        for edge in edges.iter_mut() {
            if edge.src_host.is_empty() {
                if let Some(hostname) = ip_to_hostname.get(&edge.src_ip) {
                    edge.src_host = hostname.clone();
                }
            }
            if edge.dest_host.is_empty() {
                if let Some(hostname) = ip_to_hostname.get(&edge.dest_ip) {
                    edge.dest_host = hostname.clone();
                }
            }
        }
    }
}

/// A single lateral movement edge (connection from one host to another)
#[derive(Debug, Clone)]
struct LateralEdge {
    timestamp: String,
    user: String,
    src_host: String,
    dest_host: String,
    src_ip: String,
    dest_ip: String,
    src_port: String,
    dest_port: String,
    method: String,        // "auth", "network", "process"
    method_detail: String, // e.g., "rdp", "ssh", "psexec", "smb"
    hop_number: u32,
    process_name: String,
    auth_type: String,
    auth_result: String,
    source_type: String,
}

/// Extract a lateral movement edge from a ClickHouse event row
fn extract_edge(event: &serde_json::Value, hop: u32, method: &str) -> Option<LateralEdge> {
    // Strip FQDN suffix at intake so BFS frontier + graph-aggregator node
    // collapse stay consistent. Matches the old frontend `normalizeHostname`.
    let src_host = normalize_host_for_compare(&get_str(event, "src_host"));
    let dest_host = normalize_host_for_compare(&get_str(event, "dest_host"));
    let src_ip = get_str(event, "src_ip");
    let dest_ip = get_str(event, "dest_ip");

    // Skip localhost sources — e.g. Kerberos TGT requests logged with src_ip=::1
    // on the DC itself. These are local operations, not lateral movement.
    if is_localhost(&src_ip) || is_localhost(&dest_ip) {
        return None;
    }

    // Must have both a source AND destination to form a lateral movement edge.
    // Events with only a source (local activity) are not lateral movement.
    let has_src = !src_host.is_empty() || !src_ip.is_empty();
    let has_dest = !dest_host.is_empty() || !dest_ip.is_empty();
    if !has_src || !has_dest {
        return None;
    }

    // Skip edges where source and destination are the same host (local activity, not lateral)
    let src_key = if !src_host.is_empty() {
        &src_host
    } else {
        &src_ip
    };
    let dest_key = if !dest_host.is_empty() {
        &dest_host
    } else {
        &dest_ip
    };
    if src_key.eq_ignore_ascii_case(dest_key) {
        return None;
    }

    let dest_port = get_str(event, "dest_port");
    let process_name = get_str(event, "process_name");
    let auth_type = get_str(event, "auth_type");

    // Determine method detail
    let method_detail = match method {
        "auth" => {
            if !auth_type.is_empty() {
                auth_type.to_lowercase()
            } else if dest_port == "3389" {
                "rdp".to_string()
            } else if dest_port == "22" {
                "ssh".to_string()
            } else {
                "logon".to_string()
            }
        }
        "network" => match dest_port.as_str() {
            "3389" => "rdp".to_string(),
            "22" => "ssh".to_string(),
            "445" | "139" => "smb".to_string(),
            "5985" | "5986" => "winrm".to_string(),
            "135" => "dcom".to_string(),
            _ => format!("port:{}", dest_port),
        },
        "process" => {
            let pname = process_name.to_lowercase();
            if pname.contains("psexe") {
                "psexec".to_string()
            } else if pname.contains("wmic") {
                "wmic".to_string()
            } else if pname.contains("winrs") {
                "winrs".to_string()
            } else if pname.contains("powershell") || pname.contains("pwsh") {
                "powershell_remoting".to_string()
            } else if pname.contains("mstsc") {
                "rdp".to_string()
            } else if pname.contains("ssh") {
                "ssh".to_string()
            } else if pname.contains("schtasks") {
                "scheduled_task".to_string()
            } else if pname.contains("sc.exe") {
                "service_creation".to_string()
            } else {
                process_name.clone()
            }
        }
        _ => method.to_string(),
    };

    Some(LateralEdge {
        timestamp: get_str(event, "timestamp"),
        user: get_str(event, "user"),
        src_host,
        dest_host,
        src_ip,
        dest_ip,
        src_port: get_str(event, "src_port"),
        dest_port,
        method: method.to_string(),
        method_detail,
        hop_number: hop,
        process_name,
        auth_type,
        auth_result: get_str(event, "auth_result"),
        source_type: get_str(event, "source_type"),
    })
}

/// Deduplicate edges: keep one edge per (src, dest, method, minute) combination
fn dedup_edges(edges: Vec<LateralEdge>) -> Vec<LateralEdge> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result: Vec<LateralEdge> = Vec::new();

    for edge in edges {
        // Truncate timestamp to minute for dedup
        let ts_minute = crate::text_bounds::prefix_at_most(&edge.timestamp, 16);
        // Use hostname if available, fall back to IP for dedup key. FQDN
        // gets stripped so chain events (`ws-sales-002.corp.local`) and
        // ambient events (`ws-sales-002`) dedupe against each other.
        let src = if !edge.src_host.is_empty() {
            normalize_host_for_compare(&edge.src_host)
        } else {
            edge.src_ip.to_lowercase()
        };
        let dest = if !edge.dest_host.is_empty() {
            normalize_host_for_compare(&edge.dest_host)
        } else {
            edge.dest_ip.to_lowercase()
        };
        let key = format!(
            "{}|{}|{}|{}|{}",
            src, dest, edge.method, edge.method_detail, ts_minute
        );
        if seen.insert(key) {
            result.push(edge);
        }
    }
    result
}

/// Physical columns the hop predicates reference, resolved through the active
/// schema profile (NAN-1241). Built once per `| lateral` invocation by
/// [`LateralPredicateColumns::resolve`]. For the UDM profile each field resolves
/// to its own name (e.g. `user` → `"user"`), so the predicate SQL is byte-equivalent
/// to the previous hardcodes (modulo the seam's uniform reserved-word quoting);
/// under OCSF they resolve to the promoted columns. Fields the schema does not map
/// are `None`, and the predicate terms that depend on them are dropped.
struct LateralPredicateColumns {
    /// Active schema identity — gates value-semantics that differ between UDM and
    /// OCSF (e.g. auth columns are STRINGs under UDM but INTs under OCSF, so the
    /// `!= ''` predicate is a ClickHouse type error against OCSF). NAN-1241.
    schema_id: crate::schema::SchemaId,
    user: String,
    src_host: String,
    dest_host: String,
    src_ip: String,
    dest_ip: String,
    dest_port: String,
    auth_type: Option<String>,
    auth_result: Option<String>,
    action: Option<String>,
    source_type: String,
    process_name: Option<String>,
}

impl LateralPredicateColumns {
    fn resolve(profile: &dyn crate::schema::SchemaProfile) -> Self {
        // Entity/dedup columns always have a physical home in both schemas; fall
        // back to the literal name if a schema unexpectedly omits one so the query
        // still parses (rather than producing malformed SQL).
        let req = |udm: &str| -> String {
            profile.udm_column_sql(udm).unwrap_or_else(|| udm.to_string())
        };
        LateralPredicateColumns {
            schema_id: profile.id(),
            user: req("user"),
            src_host: req("src_host"),
            dest_host: req("dest_host"),
            src_ip: req("src_ip"),
            dest_ip: req("dest_ip"),
            dest_port: req("dest_port"),
            // Optional predicate axes — dropped from the WHERE when unmapped.
            auth_type: profile.udm_column_sql("auth_type"),
            auth_result: profile.udm_column_sql("auth_result"),
            action: profile.udm_column_sql("action"),
            // NAN-1887: `source_type` is consumed ONLY by string ops against the
            // OPERATIONAL provenance/routing column — the auth predicate's
            // `lower(source_type) LIKE '%auth%'` and the per-source RBAC deny-set
            // gate's `lower(source_type) NOT IN (…)` (`resolve()` at line 124). It
            // must therefore resolve via the profile's field resolution
            // (`column_sql` → `resolve()`), NOT `udm_column_sql` (the UDM→OCSF
            // *taxonomy* map). Under OCSF the taxonomy map sends the UDM `source_type`
            // concept to `class_uid` (a `UInt32`), and `lower(class_uid)` is a
            // ClickHouse type error (Code 43, Illegal type UInt32 of argument of
            // function lower) — it broke every `| lateral` run on OCSF, and (latently)
            // the RBAC gate for any per-source-scoped caller. `resolve("source_type")`
            // returns the operational String `source_type` column under both UDM and
            // OCSF; for UDM this is byte-identical to `req` (the default
            // `udm_column_sql` IS `column_sql`).
            source_type: profile.column_sql("source_type"),
            process_name: profile.udm_column_sql("process_name"),
        }
    }

    /// WHERE body identifying authentication-style events for a hop.
    ///
    /// VALUE-SEMANTICS SPLIT (NAN-1241): under UDM, `auth_type`/`auth_result`
    /// resolve to STRING columns and "this is an auth event" is `col != ''`. Under
    /// OCSF those same UDM-semantic names resolve to INT taxonomy columns
    /// (`auth_protocol_id`, `status_id`, both `UInt32`), so `col != ''` is a
    /// ClickHouse type error (500) and yields zero auth edges. OCSF instead
    /// detects an auth event via the IAM category taxonomy (`category_uid = 3`,
    /// the shared `auth_predicate`) ORed with non-zero auth ints — never an
    /// `int != ''` comparison and never `lower()`/string ops on an int column.
    ///
    /// UDM output is byte-identical to the legacy predicate; terms whose column is
    /// unmapped are dropped (always leaves at least the source_type term).
    fn auth_where(&self) -> String {
        match self.schema_id {
            crate::schema::SchemaId::Ocsf | crate::schema::SchemaId::Deviations => self.auth_where_ocsf(),
            crate::schema::SchemaId::Udm
            | crate::schema::SchemaId::Spans
            | crate::schema::SchemaId::Metrics
            | crate::schema::SchemaId::Risk | crate::schema::SchemaId::Signals => self.auth_where_udm(),
        }
    }

    /// UDM auth predicate — STRING columns, byte-identical to the legacy hardcode.
    fn auth_where_udm(&self) -> String {
        let mut terms: Vec<String> = Vec::new();
        if let Some(ref c) = self.auth_type {
            terms.push(format!("{c} != ''"));
        }
        if let Some(ref c) = self.auth_result {
            terms.push(format!("{c} != ''"));
        }
        if let Some(ref c) = self.action {
            terms.push(format!("position(lower({c}), 'login') > 0"));
            terms.push(format!("position(lower({c}), 'logon') > 0"));
        }
        terms.push(format!("lower({}) LIKE '%auth%'", self.source_type));
        terms.join(" OR ")
    }

    /// OCSF auth predicate — the Authentication class minus Logoff
    /// (NAN-5271 E, `Concept::AuthAttempt`).
    ///
    /// The previous form ORed `status_id != 0` / `auth_protocol_id != 0` into
    /// the IAM-category test. `status_id` is a BASE-event attribute set on every
    /// class (Success on HTTP, network, process …), so every OCSF event became
    /// an "auth hop": proxy (4002) and Sysmon network (4001) rows used up
    /// `MAX_EVENTS_PER_HOP` and could push real logons out. The source-name
    /// `LIKE '%auth%'` heuristic is dropped for the same reason — under OCSF the
    /// class says what an event is. Logoff is excluded: it ends a session, it is
    /// not a credential use, and it doubled every edge.
    fn auth_where_ocsf(&self) -> String {
        crate::schema::ocsf_predicates::Concept::AuthAttempt.sql().to_string()
    }

    /// WHERE body identifying network/lateral-port events for a hop. Mirrors the
    /// legacy UDM predicate; the `action` connection term is dropped when unmapped.
    fn network_where(&self) -> String {
        let mut port_or_action = format!(
            "{dest_port} IN (22, 445, 3389, 5985, 5986, 135, 139)",
            dest_port = self.dest_port
        );
        if let Some(ref c) = self.action {
            port_or_action.push_str(&format!(" OR position(lower({c}), 'connection') > 0"));
        }
        format!(
            "{dest_ip} != '' AND {dest_ip} != {src_ip} AND ({port_or_action})",
            dest_ip = self.dest_ip,
            src_ip = self.src_ip,
        )
    }

    /// WHERE body identifying remote-execution process events for a hop. Returns
    /// `None` when the schema has no `process_name` column (no edges derivable).
    fn process_where(&self) -> Option<String> {
        let process_name = self.process_name.as_ref()?;
        let mut tool_terms = vec![
            format!("position(lower({process_name}), 'psexe') > 0"),
            format!("position(lower({process_name}), 'wmic') > 0"),
            format!("position(lower({process_name}), 'winrs') > 0"),
            format!("position(lower({process_name}), 'powershell') > 0"),
            format!("position(lower({process_name}), 'pwsh') > 0"),
            format!("position(lower({process_name}), 'mstsc') > 0"),
            format!("position(lower({process_name}), 'ssh') > 0"),
            format!("position(lower({process_name}), 'schtasks') > 0"),
            format!("position(lower({process_name}), 'sc.exe') > 0"),
        ];
        if let Some(ref c) = self.action {
            tool_terms.push(format!("position(lower({c}), 'service') > 0"));
        }
        Some(format!(
            "{process_name} != '' \
             AND ({dest_ip} != '' OR {dest_host} != '') \
             AND ({tools})",
            dest_ip = self.dest_ip,
            dest_host = self.dest_host,
            tools = tool_terms.join(" OR "),
        ))
    }
}

/// Build a parameterized ClickHouse WHERE clause matching any of the given hosts.
/// Returns (sql_fragment with ? placeholders, bind values).
/// Each IN clause gets its own set of placeholders since ClickHouse binds are positional.
fn build_host_clause(
    hosts: &HashSet<String>,
    cols: &LateralPredicateColumns,
) -> (String, Vec<String>) {
    if hosts.is_empty() {
        return ("1=0".to_string(), vec![]);
    }

    // Normalize frontier entries to short hostnames (strip anything after the
    // first dot) before sending to ClickHouse. The SQL comparison also uses
    // `splitByChar('.', lower(col))[1]` so FQDN rows like
    // `ws-sales-002.corp.local` match a short frontier entry `ws-sales-002`.
    // Mirror of the old `normalizeHostname` in the frontend graph — keeps
    // both chain-generator (FQDN) and ambient (short) events in one node.
    let host_vec: Vec<String> = hosts
        .iter()
        .map(|h| normalize_host_for_compare(h))
        .collect();
    let placeholders = vec!["?"; host_vec.len()].join(",");

    // 4 IN clauses, each needs its own copy of bind values. Host columns get
    // FQDN-stripped at compare time; IP columns are compared as-is. Column names
    // resolve through the active schema profile (UDM → byte-identical names).
    let sql = format!(
        "(splitByChar('.', lower({src_host}))[1] IN ({placeholders}) \
         OR splitByChar('.', lower({dest_host}))[1] IN ({placeholders}) \
         OR lower({src_ip}) IN ({placeholders}) \
         OR lower({dest_ip}) IN ({placeholders}))",
        src_host = cols.src_host,
        dest_host = cols.dest_host,
        src_ip = cols.src_ip,
        dest_ip = cols.dest_ip,
    );

    // Repeat values 4 times (once per IN clause)
    let mut bind_values = Vec::with_capacity(host_vec.len() * 4);
    for _ in 0..4 {
        bind_values.extend(host_vec.iter().cloned());
    }

    (sql, bind_values)
}

/// Build the lateral-movement SELECT projection for `profile`. Free function so
/// the projection is unit-testable without constructing a `SearchService`; see
/// [`SearchService::lateral_columns`] for the resolution rules (and the NAN-1892
/// `source_type` exception that keeps the SELECT alias from shadowing the WHERE).
fn build_lateral_columns(profile: &dyn crate::schema::SchemaProfile) -> String {
    LATERAL_FIELDS
        .iter()
        .filter_map(|field| {
            // NAN-1892: `source_type` resolves to the OPERATIONAL String column
            // (`column_sql`), NOT the UDM→OCSF taxonomy `class_uid`
            // (`udm_column_sql`), so the projected `… AS source_type` alias matches
            // the physical column the hop WHERE filters on. Every other field uses
            // the taxonomy/unified resolution (class-split concepts need the unified
            // column; NAN-1348) and its WHERE references the physical name, not the
            // alias, so no shadow occurs.
            let col = if *field == "source_type" {
                Some(profile.column_sql(field))
            } else if profile.id() == crate::schema::SchemaId::Ocsf {
                // NAN-5271 E: `auth_type` / `auth_result` resolve to enum INTs
                // under OCSF (`auth_protocol_id`, `status_id`), so edge labels
                // read "1"/"2". Project the sibling caption ("Kerberos",
                // "Failure") the edge label is built from instead.
                match crate::schema::ocsf_predicates::display_caption_column(field) {
                    Some(caption) => Some(crate::query::escape_identifier(caption)),
                    None => profile.udm_column_sql(field),
                }
            } else {
                profile.udm_column_sql(field)
            };
            // NAN-2211: alias to the profile's CANONICAL name, not the raw
            // resolution key — UDM's `action` projects as `event_type`, matching
            // what every other search read path emits since NAN-2208. Identity
            // for every other field and for OCSF (no renames), so the rest of
            // the projection is byte-identical.
            col.map(|col| format!("{col} AS {}", profile.canonical_field_name(field)))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Build one lateral-hop secondary query (auth / network / process — all three
/// share this exact shape). Extracted into a free function so the NAN-1797
/// source-scope gate is unit-testable without a live ClickHouse.
///
/// The method WHERE is always parenthesized (it is an OR-chain for UDM auth)
/// and, when present, the scope predicate is ANDed in, so a scoped caller's
/// hop expansion can never read a denied source_type.
#[allow(dead_code)]
#[cfg(test)]
fn build_hop_sql(
    lateral_columns: &str,
    logs_table: &str,
    entity_clause: &str,
    method_where: &str,
    scope_predicate: Option<&str>,
) -> String {
    build_hop_sql_with_limit(
        lateral_columns,
        logs_table,
        entity_clause,
        method_where,
        scope_predicate,
        super::deep_scan::INTERACTIVE_LATERAL_EVENTS_PER_HOP,
    )
}

fn build_hop_sql_with_limit(
    lateral_columns: &str,
    logs_table: &str,
    entity_clause: &str,
    method_where: &str,
    scope_predicate: Option<&str>,
    max_events_per_hop: usize,
) -> String {
    // NAN-1412: one WHERE (time bounds + entity + method), no explicit
    // PREWHERE — an explicit PREWHERE disables ClickHouse's auto
    // move-to-prewhere for every other filter.
    let scope_and = scope_predicate
        .map(|pred| format!(" AND {pred}"))
        .unwrap_or_default();
    format!(
        r#"SELECT {lateral_columns}
                    FROM {logs_table}
                    WHERE timestamp BETWEEN ? AND ?
                        AND ({entity_clause})
                        AND ({method_where}){scope_and}
                    ORDER BY timestamp ASC
                    LIMIT {max_events_per_hop}"#
    )
}

/// Build the lateral-view IP→hostname resolution SQL over `identity_observations`,
/// gated by the caller's source-scope deny-set.
///
/// NAN-2009 (F24): the lateral hostname enrichment reads a SEPARATE dataset the
/// hop queries' `source_type` gate does not cover — `identity_observations`,
/// whose source_type column is named `source` (NAN-1797). Without this gate a
/// scoped caller re-surfaces IP→hostname mappings observed only by a denied
/// source, exactly as `resolve_asset_identities` (asset.rs) already guards. An
/// empty deny-set renders no predicate → byte-identical SQL.
fn lateral_hostname_resolution_sql(
    identity_table: &str,
    placeholders: &str,
    deny_set: &BTreeSet<String>,
) -> String {
    let scope_and = source_scope_bound_predicate("source", deny_set)
        .map(|pred| format!(" AND {pred}"))
        .unwrap_or_default();
    format!(
        r#"SELECT ip, hostname
            FROM (
                SELECT ip, hostname,
                    ROW_NUMBER() OVER (PARTITION BY ip ORDER BY source_priority DESC, observed_at DESC) AS rn
                FROM {identity_table}
                WHERE ip IN ({placeholders}) AND hostname != ''{scope_and}
            )
            WHERE rn = 1"#
    )
}

/// Server-side ClickHouse query parameter that carries a source-scope deny
/// list as `Array(String)` (NAN-5722 review). The denied names never enter
/// the SQL text,
/// so a `?`, `?fields` or quote in a name cannot be read as a client-side bind
/// or break the statement.
pub const SOURCE_SCOPE_DENY_PARAM: &str = "nano_source_deny";

/// `lower(<column_expr>) NOT IN {nano_source_deny:Array(String)}`. Pair it
/// with [`source_scope_param_values`] bound via `Query::param`.
pub fn source_scope_param_predicate(column_expr: &str) -> String {
    format!("lower({column_expr}) NOT IN {{{SOURCE_SCOPE_DENY_PARAM}:Array(String)}}")
}

/// The lowercased deny values for [`SOURCE_SCOPE_DENY_PARAM`] (the same
/// lowercase normalization as the nPL injector), or `None` when nothing
/// is denied and no predicate should be emitted.
pub fn source_scope_param_values(deny_set: &BTreeSet<String>) -> Option<Vec<String>> {
    (!deny_set.is_empty()).then(|| deny_set.iter().map(|v| v.to_lowercase()).collect())
}

/// NAN-5793: the ClickHouse source-scope predicate over `column_expr` for a
/// caller's deny-set, in its BOUND form: `None` for an empty deny-set (an
/// unrestricted caller pays nothing), else
/// `lower(<column_expr>) NOT IN {nano_source_deny:Array(String)}`.
///
/// The denied names never enter the SQL text, so a `?` in one cannot be read
/// by the driver as a client-side bind (failing the query, or shifting every
/// later bind), and `?fields` cannot be rewritten. Every query whose SQL
/// carries this predicate MUST go through [`bind_source_scope`] with the same
/// deny-set. This is the ONE builder for hand-built ClickHouse side-door SQL
/// (identity, asset, cloud, telemetry, health, AI, …); nPL paths go through
/// `enforce_source_scope` instead — never both (no double gating).
pub fn source_scope_bound_predicate(
    column_expr: &str,
    deny_set: &BTreeSet<String>,
) -> Option<String> {
    (!deny_set.is_empty()).then(|| source_scope_param_predicate(column_expr))
}

/// NAN-5793: bind a caller's deny-set as the server-side
/// [`SOURCE_SCOPE_DENY_PARAM`] parameter that [`source_scope_bound_predicate`]
/// references. An empty deny-set binds nothing (that SQL never references the
/// parameter). ClickHouse ignores a bound parameter the SQL does not use, so
/// binding every query of a scoped read is safe.
pub fn bind_source_scope(
    query: clickhouse::query::Query,
    deny_set: &BTreeSet<String>,
) -> clickhouse::query::Query {
    match source_scope_param_values(deny_set) {
        Some(values) => query.param(SOURCE_SCOPE_DENY_PARAM, values),
        None => query,
    }
}

/// NAN-5793: a ClickHouse client view whose every query binds a caller's
/// deny-set (see [`bind_source_scope`]). For a read whose many sub-queries
/// all carry [`source_scope_bound_predicate`], shadow the client once
/// (`let clickhouse = SourceScopedClient::new(ch, scope.deny_set());`) so no
/// sub-query can miss the binding.
#[derive(Clone, Copy)]
pub struct SourceScopedClient<'a> {
    client: &'a clickhouse::Client,
    deny_set: &'a BTreeSet<String>,
}

impl<'a> SourceScopedClient<'a> {
    pub fn new(client: &'a clickhouse::Client, deny_set: &'a BTreeSet<String>) -> Self {
        Self { client, deny_set }
    }

    /// `client.query(sql)` with the deny-set bound.
    pub fn query(&self, sql: &str) -> clickhouse::query::Query {
        bind_source_scope(self.client.query(sql), self.deny_set)
    }
}

/// Render a caller's source-scope deny-set as a LITERAL predicate. Allowed
/// only where a `?` in a literal is inert (NAN-5793):
///
/// - **PostgreSQL** queries (the AI data-access fallbacks that read the PG
///   event mirror): sqlx's PostgreSQL placeholders are `$n`.
/// - **nPL-generated** SQL (`ClickHouseSqlGenerator`): its output carries
///   user literals too, and every executor of it doubles `?` inside string
///   literals (`escape_question_marks_in_strings`).
///
/// NEVER use this for hand-built ClickHouse SQL: the `clickhouse` driver
/// parses `?` inside string literals as a bind, so a denied name with `?`
/// fails the query or shifts later binds, and `?fields` is rewritten. Use
/// [`source_scope_bound_predicate`] + [`bind_source_scope`] there. The
/// `source_scope_inline_guard` test pins the callers of this function.
///
/// - Empty deny set → `None`.
/// - Single member → `lower(col) != 'x'`.
/// - Multiple members → `lower(col) NOT IN ('a', 'b', …)` in BTreeSet order.
///
/// Values are lowercased and single-quote/backslash-escaped.
pub use nanosiem_query::scope::source_scope_literal_predicate;

/// Strip everything after the first dot and lowercase. Mirror of the old
/// `normalizeHostname` so `ws-sales-002.corp.local` and `ws-sales-002`
/// collapse to the same frontier key.
fn normalize_host_for_compare(h: &str) -> String {
    let lower = h.to_lowercase();
    match lower.find('.') {
        Some(idx) if idx > 0 => lower[..idx].to_string(),
        _ => lower,
    }
}

/// Extract a string field value from a JSON event.
/// Handles both string and numeric JSON values (ClickHouse JSONEachRow
/// returns integer columns like dest_port as numbers, not strings).
fn get_str(event: &serde_json::Value, field: &str) -> String {
    match event.get(field) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => {
            // Skip ClickHouse integer defaults (0) — treat as empty
            if let Some(i) = n.as_u64() {
                if i == 0 {
                    return String::new();
                }
            }
            n.to_string()
        }
        _ => String::new(),
    }
}

/// Check if an IP is a localhost/loopback address
fn is_localhost(ip: &str) -> bool {
    matches!(ip, "::1" | "127.0.0.1" | "0.0.0.0" | "0:0:0:0:0:0:0:1")
}

/// Physical result-row keys to try for a UDM seed candidate, in priority
/// order: the class-spanning UNIFIED column (OCSF materializes
/// coalesce(primary, fallback); present in result rows), the resolved
/// primary column, then the raw name. UDM yields just the raw name
/// (NAN-1348).
fn lateral_seed_keys(profile: &dyn crate::schema::SchemaProfile, udm: &str) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    if let Some(unified) = profile.class_split_column(udm) {
        keys.push(unified);
    }
    if let crate::schema::FieldResolution::ExplicitColumn(c) = profile.resolve(udm) {
        if !keys.contains(&c) {
            keys.push(c);
        }
    }
    if !keys.iter().any(|k| k == udm) {
        keys.push(udm.to_string());
    }
    keys
}

/// Extract the first non-empty value for a field from the result set
fn extract_field_value(results: &[serde_json::Value], field: &str) -> Option<String> {
    for result in results {
        if let Some(value) = result.get(field).and_then(|v| v.as_str()) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod source_scope_tests {
    use super::*;

    fn deny(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// Build the three secondary hop SQLs (auth / network / process) exactly as
    /// `build_lateral_view` does for the UDM profile.
    fn secondary_sqls(scope_predicate: Option<&str>) -> Vec<String> {
        let profile = crate::schema::UdmProfile::new();
        let cols = LateralPredicateColumns::resolve(&profile);
        let entity_clause = "lower(user) = lower(?)";
        [
            cols.auth_where(),
            cols.network_where(),
            cols.process_where().expect("UDM maps process_name"),
        ]
        .iter()
        .map(|method_where| {
            build_hop_sql(
                "timestamp, source_type, user",
                "logs",
                entity_clause,
                method_where,
                scope_predicate,
            )
        })
        .collect()
    }

    /// NAN-1797: a nonempty deny-set must gate ALL THREE secondary queries —
    /// they are fresh scans that do not inherit the base query's injection.
    #[test]
    fn nonempty_deny_set_gates_all_three_secondary_queries() {
        let pred = source_scope_bound_predicate(
            "source_type",
            &deny(&["audit", "windows_sysmon"]),
        )
        .expect("nonempty deny set must render");
        assert_eq!(pred, "lower(source_type) NOT IN {nano_source_deny:Array(String)}");
        for sql in secondary_sqls(Some(&pred)) {
            assert!(
                sql.contains("lower(source_type) NOT IN {nano_source_deny:Array(String)}"),
                "secondary query missing scope gate: {sql}"
            );
            // NAN-5793: the denied names travel as a bound parameter.
            assert!(!sql.contains("windows_sysmon"), "deny name inlined: {sql}");
            // The method WHERE is an OR-chain (auth) — the gate must be ANDed
            // against the PARENTHESIZED method predicate, not the last OR term.
            assert!(
                sql.contains(") AND lower(source_type) NOT IN"),
                "scope gate must AND against the whole method WHERE: {sql}"
            );
        }
    }

    /// Empty deny set (unrestricted / SYSTEM caller) → predicate absent and the
    /// SQL byte-identical to the pre-scoping form.
    #[test]
    fn empty_deny_set_emits_no_gate_in_any_secondary_query() {
        assert_eq!(
            source_scope_bound_predicate("source_type", &BTreeSet::new()),
            None
        );
        assert_eq!(source_scope_param_values(&BTreeSet::new()), None);
        for sql in secondary_sqls(None) {
            assert!(
                !sql.contains("NOT IN") && !sql.to_lowercase().contains("lower(source_type) !="),
                "unrestricted scope must not inject any source_type gate: {sql}"
            );
        }
    }

    /// NAN-5793: a single-member deny set renders the same bound form; the
    /// name itself never reaches the SQL text.
    #[test]
    fn single_member_deny_set_renders_the_bound_form() {
        assert_eq!(
            source_scope_bound_predicate("source_type", &deny(&["audit"])).as_deref(),
            Some("lower(source_type) NOT IN {nano_source_deny:Array(String)}")
        );
    }

    /// Bound values are lowercased (case-safe on OCSF) and otherwise verbatim:
    /// a quote or `?` is data in the parameter, not SQL.
    #[test]
    fn bound_deny_values_are_lowercased_and_verbatim() {
        assert_eq!(
            source_scope_param_values(&deny(&["Weird'Name?", "OTEL_TRACES"])),
            Some(vec!["otel_traces".to_string(), "weird'name?".to_string()])
        );
    }

    /// The PostgreSQL-only literal form keeps its escaping.
    #[test]
    fn pg_literal_deny_values_are_lowercased_and_escaped() {
        assert_eq!(
            source_scope_literal_predicate("source_type", &deny(&["Weird'Name", "OTEL_TRACES"]))
                .as_deref(),
            Some("lower(source_type) NOT IN ('otel_traces', 'weird''name')")
        );
        assert_eq!(
            source_scope_literal_predicate("source_type", &deny(&["audit"])).as_deref(),
            Some("lower(source_type) != 'audit'")
        );
    }

    /// NAN-2009 (F24): the lateral IP→hostname enrichment reads
    /// `identity_observations` (source_type column = `source`). A scoped caller
    /// must gate it; an unrestricted caller must stay byte-identical.
    #[test]
    fn lateral_hostname_resolution_gates_identity_observations() {
        let scoped = lateral_hostname_resolution_sql(
            "identity_observations",
            "?,?",
            &deny(&["windows_dns"]),
        );
        assert!(
            scoped.contains(
                "AND hostname != '' AND lower(source) NOT IN {nano_source_deny:Array(String)}"
            ) && !scoped.contains("windows_dns"),
            "scoped hostname resolution must gate on the source column:\n{scoped}"
        );

        let unscoped =
            lateral_hostname_resolution_sql("identity_observations", "?,?", &BTreeSet::new());
        assert!(
            !unscoped.contains("lower(source)"),
            "unrestricted caller must emit no gate:\n{unscoped}"
        );
        assert!(
            unscoped.contains("WHERE ip IN (?,?) AND hostname != ''"),
            "unrestricted SQL must be byte-identical to the pre-fix form:\n{unscoped}"
        );
    }

    /// NAN-1887: the per-source RBAC deny-set gate is built from
    /// `cols.source_type`, so under OCSF it must reference the OPERATIONAL String
    /// `source_type` column — NOT the `class_uid` UInt32 the UDM→OCSF taxonomy map
    /// resolves `source_type` to. `lower(class_uid) NOT IN (…)` is a ClickHouse type
    /// error (Code 43) that would break `| lateral` for any per-source-scoped caller
    /// on an OCSF tenant. Empirically confirmed against local `nanosiem.ocsf_logs`.
    #[test]
    fn ocsf_scope_gate_uses_operational_source_type_not_class_uid() {
        let profile = crate::schema::OcsfProfile::new();
        let cols = LateralPredicateColumns::resolve(&profile);
        let pred = source_scope_bound_predicate(&cols.source_type, &deny(&["audit"]))
            .expect("nonempty deny set must render");
        assert_eq!(pred, "lower(source_type) NOT IN {nano_source_deny:Array(String)}");
        assert!(
            !pred.contains("class_uid"),
            "OCSF scope gate must not reference the class_uid UInt32 column: {pred}"
        );
    }

    /// The empty-predicate hop SQL is byte-identical to the legacy inline
    /// `format!` block (whitespace and all) — regression guard for the
    /// extraction into `build_hop_sql`.
    #[test]
    fn hop_sql_without_scope_matches_legacy_shape() {
        let sql = build_hop_sql("a, b", "logs", "1=1", "x != ''", None);
        let expected = r#"SELECT a, b
                    FROM logs
                    WHERE timestamp BETWEEN ? AND ?
                        AND (1=1)
                        AND (x != '')
                    ORDER BY timestamp ASC
                    LIMIT 10000"#;
        assert_eq!(sql, expected);
    }
}

#[cfg(test)]
mod lateral_seed_tests {
    use super::*;

    /// NAN-1348: OCSF seed candidates must include the class-split UNIFIED
    /// column — endpoint/sysmon events carry their host in the fallback
    /// (`device.hostname`) and user in `actor.user.name`, both of which only
    /// the unified column spans. resolve() alone (the primary) found nothing.
    #[test]
    fn ocsf_seed_keys_span_class_splits() {
        let p = crate::schema::OcsfProfile::new();
        let host_keys = lateral_seed_keys(&p, "src_host");
        assert_eq!(
            host_keys.first().map(String::as_str),
            Some("src_host_unified"),
            "unified column must be tried first: {host_keys:?}"
        );
        let user_keys = lateral_seed_keys(&p, "user");
        assert!(
            user_keys.iter().any(|k| k == "user_unified"),
            "user must span actor.user.name via the unified column: {user_keys:?}"
        );
        let ip_keys = lateral_seed_keys(&p, "src_ip");
        assert!(
            ip_keys.iter().any(|k| k == "src_endpoint.ip"),
            "non-split concepts resolve to their promoted column: {ip_keys:?}"
        );
    }

    /// UDM is byte-identical: no class splits, resolve() returns the name
    /// itself — exactly the raw-key lookup the code always did.
    #[test]
    fn udm_seed_keys_are_the_raw_names() {
        let p = crate::schema::UdmProfile::new();
        for f in ["src_host", "dest_host", "src_ip", "dest_ip", "user"] {
            assert_eq!(lateral_seed_keys(&p, f), vec![f.to_string()]);
        }
    }
}

#[cfg(test)]
mod auth_predicate_tests {
    use super::*;

    /// NAN-1887 + NAN-5271 E: on OCSF the auth hop is the Authentication class
    /// minus Logoff. It must never `lower()` the UInt32 `class_uid` (NAN-1887's
    /// Code 43), and it must never OR in `status_id != 0` / `auth_protocol_id
    /// != 0` — `status_id` is set on every OCSF class, so that turned every
    /// proxy / network / process event into an auth hop (NAN-5271 #6).
    #[test]
    fn ocsf_auth_where_is_the_authentication_class_only() {
        let p = crate::schema::OcsfProfile::new();
        let sql = LateralPredicateColumns::resolve(&p).auth_where();
        assert_eq!(sql, crate::schema::ocsf_predicates::AUTH_ATTEMPT);
        assert!(!sql.contains("lower(class_uid)"), "{sql}");
        assert!(!sql.contains("status_id"), "{sql}");
        assert!(!sql.contains("auth_protocol_id"), "{sql}");
        assert!(!sql.contains("source_type"), "{sql}");
    }

    /// NAN-5271 E: OCSF edge labels come from the caption columns, so a hop
    /// reads "kerberos" / "Failure", not the enum ints "2" / "2".
    #[test]
    fn ocsf_projection_labels_auth_with_captions() {
        let cols = build_lateral_columns(&crate::schema::OcsfProfile::new());
        assert!(cols.contains("auth_protocol AS auth_type"), "{cols}");
        assert!(cols.contains("status AS auth_result"), "{cols}");
        assert!(!cols.contains("auth_protocol_id"), "{cols}");
        assert!(!cols.contains("status_id"), "{cols}");
    }

    /// UDM stays byte-identical: `source_type` IS the operational String column, so
    /// the fix (routing through `column_sql` instead of `udm_column_sql`) is a no-op
    /// — the default `udm_column_sql` already delegates to `column_sql`.
    #[test]
    fn udm_auth_where_unchanged() {
        let p = crate::schema::UdmProfile::new();
        let sql = LateralPredicateColumns::resolve(&p).auth_where();
        assert!(
            sql.contains("lower(source_type) LIKE '%auth%'"),
            "UDM auth predicate must be byte-identical to the legacy form: {sql}"
        );
        assert!(
            sql.contains("auth_type != ''") && sql.contains("auth_result != ''"),
            "UDM auth predicate must keep the STRING `!= ''` axes: {sql}"
        );
    }

    /// NAN-1892: the SELECT projection must alias the OPERATIONAL `source_type`
    /// String column, NOT `class_uid`. Projecting `class_uid AS source_type` makes
    /// ClickHouse bind the hop WHERE's bare `source_type` to that UInt32 alias →
    /// `lower(class_uid)` → Code 43, even though the predicate (NAN-1887) already
    /// says `lower(source_type)`. Projection and predicate must resolve to ONE
    /// column.
    #[test]
    fn ocsf_projection_aliases_operational_source_type_not_class_uid() {
        let p = crate::schema::OcsfProfile::new();
        let projection = build_lateral_columns(&p);
        assert!(
            projection.contains("source_type AS source_type"),
            "OCSF projection must alias the operational source_type column: {projection}"
        );
        assert!(
            !projection.contains("class_uid"),
            "OCSF projection must not alias class_uid AS source_type: {projection}"
        );
    }

    /// End-to-end assembled auth hop query (projection + auth WHERE + RBAC gate) —
    /// the exact shape `build_lateral_view` runs. Guards the whole NAN-1887/1892
    /// chain: the assembled SQL must carry the operational `source_type` alias and
    /// never alias or `lower()` `class_uid`, so no `lower()` ever sees a `UInt32`. Empirically confirmed to execute against local
    /// `nanosiem.ocsf_logs`.
    #[test]
    fn ocsf_full_auth_hop_sql_has_no_class_uid_shadow() {
        let p = crate::schema::OcsfProfile::new();
        let cols = LateralPredicateColumns::resolve(&p);
        let sql = build_hop_sql(
            &build_lateral_columns(&p),
            "ocsf_logs",
            "1=1",
            &cols.auth_where(),
            Some("lower(source_type) != 'audit'"),
        );
        assert!(
            sql.contains("source_type AS source_type"),
            "assembled hop SQL must project the operational source_type: {sql}"
        );
        // The shadow hazard is a projection ALIASED onto class_uid (or a
        // `lower()` over it). NAN-5271 E's auth hop legitimately filters on the
        // physical `class_uid` column, which no projection alias shadows.
        assert!(
            !sql.contains("class_uid AS") && !sql.contains("lower(class_uid)"),
            "assembled hop SQL must not alias or lower() class_uid (would shadow → Code 43): {sql}"
        );
        assert!(sql.contains(crate::schema::ocsf_predicates::AUTH_ATTEMPT), "{sql}");
        // NAN-1412: single WHERE, no explicit PREWHERE.
        assert!(!sql.contains("PREWHERE"), "{sql}");
    }

    /// UDM projection is byte-identical: `source_type` resolves to itself under
    /// both resolvers, so the NAN-1892 exception is a no-op.
    #[test]
    fn udm_projection_unchanged() {
        let p = crate::schema::UdmProfile::new();
        let projection = build_lateral_columns(&p);
        assert!(
            projection.contains("source_type AS source_type"),
            "UDM projection must be byte-identical: {projection}"
        );
    }

    /// NAN-2211: the lateral projection was the last search view still handing
    /// the analyst the legacy `action` name. NAN-2208 made every other read path
    /// emit the canonical `event_type`; this one aliased the resolution key
    /// verbatim, so `| lateral` results disagreed with the event list.
    #[test]
    fn udm_projection_aliases_action_to_canonical_event_type() {
        let p = crate::schema::UdmProfile::new();
        let projection = build_lateral_columns(&p);
        assert!(
            projection.contains("action AS event_type"),
            "UDM lateral projection must emit the canonical name: {projection}"
        );
        assert!(
            !projection.split(", ").any(|c| c.trim().ends_with("AS action")),
            "no column may still alias to the legacy `action`: {projection}"
        );
    }

    /// The rename is confined to the renamed field — every other alias keeps its
    /// canonical name, so the projection is otherwise byte-identical.
    #[test]
    fn udm_projection_rename_does_not_touch_other_fields() {
        let p = crate::schema::UdmProfile::new();
        let projection = build_lateral_columns(&p);
        for field in ["src_ip", "dest_ip", "user", "auth_result", "process_name", "category"] {
            assert!(
                projection.contains(&format!("AS {field}")),
                "{field} must keep its canonical alias: {projection}"
            );
        }
    }

    /// OCSF declares no renames, so its projection is unchanged — and must not
    /// acquire a UDM-only name.
    #[test]
    fn ocsf_projection_has_no_udm_rename() {
        let p = crate::schema::OcsfProfile::new();
        let projection = build_lateral_columns(&p);
        assert!(
            !projection.contains("AS event_type"),
            "OCSF must not gain the UDM rename: {projection}"
        );
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::prevalence::artifact_fields::{first_row_artifact, row_keys, row_values, ArtifactKind};

impl SearchService {
    /// Check if a search expression references _prevalence nested fields
    /// These fields are added by restructure_prevalence_fields_from_join and don't exist in SQL
    pub(crate) fn condition_references_prevalence_nested_fields(
        &self,
        expr: &crate::query::SearchExpr,
    ) -> bool {
        use crate::query::SearchExpr;

        match expr {
            SearchExpr::FieldFilter { field, .. } => field.starts_with("_prevalence."),
            SearchExpr::FunctionFilter { function, .. } => {
                self.eval_expr_references_prevalence_nested(function)
            }
            SearchExpr::FieldFunctionFilter {
                field, function, ..
            } => {
                field.starts_with("_prevalence.")
                    || self.eval_expr_references_prevalence_nested(function)
            }
            SearchExpr::InList { field, .. } => field.starts_with("_prevalence."),
            SearchExpr::And(left, right) | SearchExpr::Or(left, right) => {
                self.condition_references_prevalence_nested_fields(left)
                    || self.condition_references_prevalence_nested_fields(right)
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                self.condition_references_prevalence_nested_fields(inner)
            }
            SearchExpr::BooleanFunction(function) => {
                self.eval_expr_references_prevalence_nested(function)
            }
            SearchExpr::EvalPredicate(expression) => {
                self.eval_expr_references_prevalence_nested(expression)
            }
            SearchExpr::Keyword(_) => false,
            SearchExpr::LiteralComparison { .. } => false,
            SearchExpr::InSubsearch { .. } => false,
            // NAN-1580: the ioc term references observable columns, never the
            // `_prevalence.*` nested fields.
            SearchExpr::IocMatch { .. } => false,
        }
    }

    /// Check if an eval expression references _prevalence nested fields
    fn eval_expr_references_prevalence_nested(&self, expr: &crate::query::EvalExpression) -> bool {
        use crate::query::EvalExpression;

        match expr {
            EvalExpression::Field(field) => field.starts_with("_prevalence."),
            EvalExpression::Literal(_) => false,
            EvalExpression::FunctionCall { args, .. } => args
                .iter()
                .any(|arg| self.eval_expr_references_prevalence_nested(arg)),
            EvalExpression::BinaryOp { left, right, .. } => {
                self.eval_expr_references_prevalence_nested(left)
                    || self.eval_expr_references_prevalence_nested(right)
            }
        }
    }

    /// For each prevalence command, this method:
    /// 1. Extracts artifacts (hashes/domains) from the results
    /// 2. Queries PrevalenceService for prevalence data
    /// 3. Filters results based on threshold (filtering mode)
    /// 4. Adds _prevalence field to results (enrichment mode)
    ///
    /// Requirements: 5.3, 5.4
    pub(crate) async fn apply_prevalence_processing(
        &self,
        mut results: Vec<serde_json::Value>,
        prevalence_commands: &[PrevalenceCommandInfo],
        artifact_scope: &crate::auth::ArtifactScope,
        query_id: &str,
    ) -> Result<Vec<serde_json::Value>, SearchError> {
        for cmd in prevalence_commands {
            if let Some(unsupported) = cmd
                .conditions
                .iter()
                .find(|c| !c.field.is_clickhouse_supported())
            {
                return Err(SearchError::PrevalenceError(format!(
                    "`prevalence {}` is only supported on NanoStore (nano-spool); ClickHouse prevalence filters support hash_prevalence, domain_prevalence, hash_first_seen, and domain_first_seen.",
                    unsupported.field.as_str()
                )));
            }
        }

        let prevalence_service = match &self.prevalence_service {
            Some(service) => service,
            None => {
                // NAN-4372: a filter the backend cannot evaluate must fail the
                // query, never pass every row through. Enrich-only stages are
                // decoration and keep the warn-and-continue behavior (the
                // output-column guard reports the missing columns).
                if prevalence_commands.iter().any(|cmd| !cmd.conditions.is_empty()) {
                    return Err(SearchError::PrevalenceError(
                        "`prevalence` filter cannot run: no prevalence backend is configured for this tenant".into(),
                    ));
                }
                warn!("Prevalence command found but no prevalence service configured");
                return Ok(results);
            }
        };

        for cmd in prevalence_commands {
            let time_window = ast_to_prevalence_time_window(cmd.time_window.as_ref())?;

            if cmd.enrich {
                // Enrichment mode: add _prevalence field to all results
                results = self
                    .apply_prevalence_enrichment(
                        results,
                        prevalence_service,
                        time_window,
                        artifact_scope,
                        query_id,
                    )
                    .await?;
            }
            // NAN-4372: `prevalence <cond> enrich=true` both decorates AND
            // filters. The ClickHouse JOIN path always applied the conditions;
            // this path used to skip them whenever `enrich` was set, so the
            // documented `prevalence domain_first_seen > now() - 24h
            // enrich=true` returned every row.
            if !cmd.conditions.is_empty() {
                // Filtering mode: filter results based on prevalence conditions
                // All conditions must be satisfied (AND logic)
                for condition in &cmd.conditions {
                    results = self
                        .apply_prevalence_filtering(
                            results,
                            prevalence_service,
                            &condition.field,
                            &condition.operator,
                            &condition.threshold,
                            time_window,
                            artifact_scope,
                        )
                        .await?;
                }
            }
        }

        Ok(results)
    }

    /// Apply prevalence filtering to search results
    ///
    /// Filters results based on prevalence threshold comparison.
    /// Requirements: 5.3, 5.4
    async fn apply_prevalence_filtering(
        &self,
        results: Vec<serde_json::Value>,
        prevalence_service: &PrevalenceService,
        field: &PrevalenceField,
        operator: &PrevalenceOperator,
        threshold: &PrevalenceThreshold,
        time_window: PrevalenceTimeWindow,
        artifact_scope: &crate::auth::ArtifactScope,
    ) -> Result<Vec<serde_json::Value>, SearchError> {
        if !field.is_clickhouse_supported() {
            return Err(SearchError::PrevalenceError(format!(
                "`prevalence {}` is only supported on NanoStore (nano-spool); ClickHouse prevalence filters support hash_prevalence, domain_prevalence, hash_first_seen, and domain_first_seen.",
                field.as_str()
            )));
        }
        if results.is_empty() {
            return Ok(results);
        }

        // NAN-5293: the artifact a row is filtered on comes from the canonical
        // artifact list (`prevalence::artifact_fields`), in the same COALESCE
        // order the JOIN pushdown's `_hash_lookup` / `_domain_lookup` use
        // (NAN-1691 LOCK-STEP: both paths must key a row on the same artifact,
        // or the filter returns different rows depending on whether it pushed
        // down). These are RESULT-ROW keys: the native columns
        // (`process.file.hashes.sha256`, `query.hostname`), not the `*_unified`
        // ALIAS columns `SELECT *` omits. The pre-5293 keys resolved UDM
        // concepts through `udm_column_sql` to those ALIAS names, so no Sysmon
        // process row ever carried one and every row was dropped.
        let kind = prevalence_filter_kind(field);

        // NAN-4372: resolve the comparison up front. A first_seen field takes a
        // `now() - <duration>` cutoff and a count field takes a number; the
        // parser pairs them, and any other pairing is an error here, never a
        // pass-through. (The first_seen form used to `return Ok(results)`, so
        // `prevalence domain_first_seen > now() - 24h` returned every row.)
        let comparison = PrevalenceComparison::new(field, threshold, chrono::Utc::now())?;
        // NAN-4372: first_seen is "when was this artifact first seen", not
        // "earliest sighting inside `window=`". Lake snapshots are per-window,
        // so a 24h snapshot's first_seen for a domain known for ten days is
        // ~24h old; read it from the 30d snapshot whatever `window=` says.
        // Host counts keep the requested window. The ClickHouse JOIN path
        // agrees: its `_*_first_seen` reads the unmasked 30d dict, guarded by
        // 30d presence (see `prevalence_filter_condition_to_sql`).
        let time_window = lookup_window_for(&comparison, time_window);

        // Extract unique artifacts from results
        let artifacts: Vec<String> = results
            .iter()
            .filter_map(|row| extract_prevalence_artifact(row, kind))
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        if artifacts.is_empty() {
            // NAN-4372: no row carries the artifact, so no row can satisfy the
            // filter (a row without one is excluded below, like the JOIN
            // path's NULL). Returning `results` here passed every row.
            debug!(
                "No {:?} artifacts found for prevalence filtering; excluding all rows",
                kind
            );
            return Ok(Vec::new());
        }

        debug!(
            "Querying prevalence for {} unique artifacts",
            artifacts.len()
        );

        // Single dict-based query handles all artifacts; map keys are
        // lowercase for hash/domain (raw for IP), so lookups below must
        // lowercase the row's artifact field for hash/domain.
        let mut prevalence_map: std::collections::HashMap<String, PrevalenceFacts> =
            std::collections::HashMap::new();
        match prevalence_service
            .get_bulk_prevalence_via_dict(artifacts.as_slice(), time_window, artifact_scope)
            .await
        {
            Ok(prevalence_data) => {
                for data in prevalence_data {
                    if let Some(facts) = PrevalenceFacts::known(&data) {
                        prevalence_map.insert(data.artifact.clone(), facts);
                    }
                }
            }
            Err(e) => {
                // Fail CLOSED. A prevalence-gated filter must NOT pass rows when the
                // dict/CH lookup fails. Returning the UNFILTERED set here meant a
                // prevalence-filtered detection rule (e.g. `… | prevalence host_count < 3`)
                // fired on EVERY row whenever the dict was momentarily unavailable —
                // the opposite of "signal over noise". Exclude all rows instead,
                // mirroring the JOIN path where an absent host_count is dropped.
                warn!(
                    "Prevalence filtering failed ({}); failing closed (excluding all rows)",
                    e
                );
                return Ok(Vec::new());
            }
        }

        // NAN-1705 (D4b): artifacts the dict could not resolve (miss or
        // window-masked → absent from the map) may be brand-new — their absence
        // is negative-cached at ingest for the dict's LIFETIME (15–30 min), so a
        // rarity filter is blind to them exactly while they're newest. Re-check
        // the misses against the real-time `*_prevalence_summary` (the dict's own
        // source, which applies the same host_count < 1000 + window-mask
        // contract), keeping this residual path in LOCK-STEP with the pushdown's
        // rescue branch. Rescue failure degrades to today's behavior (misses stay
        // excluded) — it must never fail the whole filter open OR closed.
        let missing: Vec<String> = artifacts
            .iter()
            .filter(|a| !prevalence_map.contains_key(&a.to_lowercase()))
            .cloned()
            .collect();
        // Restricted "dict" lookups are already rerouted to the attributed
        // summary because the dictionary has no source dimension. Their misses
        // are therefore terminal; rescuing them would repeat the identical
        // source-summary query. Unrestricted callers retain the real-time
        // summary rescue for dictionary negative-cache misses.
        if !missing.is_empty() && artifact_scope.is_unrestricted() {
            match prevalence_service
                .get_bulk_summary_prevalence(&missing, time_window, artifact_scope)
                .await
            {
                Ok(rescued) => {
                    debug!(
                        missed = missing.len(),
                        rescued = rescued.len(),
                        "Prevalence summary rescue for dict-missed artifacts"
                    );
                    for data in rescued {
                        if let Some(facts) = PrevalenceFacts::known(&data) {
                        prevalence_map.insert(data.artifact.clone(), facts);
                    }
                    }
                }
                Err(e) => {
                    warn!(
                        "Prevalence summary rescue failed ({}); dict-missed artifacts stay excluded",
                        e
                    );
                }
            }
        }

        // Capture original count before consuming results
        let original_count = results.len();

        // Filter results based on prevalence
        let filtered_results: Vec<serde_json::Value> = results
            .into_iter()
            .filter(|row| {
                // COALESCE across the resolved fields (file_hash → process_hash for hashes),
                // matching the pushdown. A row with none of them is excluded (mirrors the JOIN
                // path where a NULL host_count is dropped by the WHERE).
                let artifact = match extract_prevalence_artifact(row, kind) {
                    Some(a) => a,
                    None => return false,
                };
                let artifact = artifact.as_str();

                // Dict-based map keys are lowercase for hash/domain (the only
                // two artifact types this filter handles); lowercase the row's
                // value to match.
                //
                // A MISS is NOT host_count 0. The dict deliberately OMITS common
                // artifacts (entities on >=1000 hosts are absent, and the rest are
                // masked to the 9999 sentinel), so a lookup miss means "common /
                // not tracked". Treating a miss as 0 inverted the filter: a common
                // artifact absent from the dict PASSED `host_count < N` — the exact
                // opposite of rare. Mirror the JOIN path's NULL semantics: a miss
                // fails EVERY comparison (SQL `NULL <cmp> x` yields NULL → the row is
                // dropped by the WHERE).
                let facts = prevalence_map.get(&artifact.to_lowercase()).copied();
                comparison.passes(facts, operator)
            })
            .collect();

        debug!(
            "Prevalence filtering: {} -> {} results",
            original_count,
            filtered_results.len()
        );

        Ok(filtered_results)
    }

    /// Apply prevalence enrichment to search results
    ///
    /// Adds _prevalence field to all results containing prevalence data.
    /// Requirements: 5.1, 5.2
    async fn apply_prevalence_enrichment(
        &self,
        mut results: Vec<serde_json::Value>,
        prevalence_service: &PrevalenceService,
        time_window: PrevalenceTimeWindow,
        artifact_scope: &crate::auth::ArtifactScope,
        query_id: &str,
    ) -> Result<Vec<serde_json::Value>, SearchError> {
        if results.is_empty() {
            tracing::debug!("Prevalence enrichment: no results to enrich");
            return Ok(results);
        }

        tracing::debug!(
            "Prevalence enrichment: processing {} results",
            results.len()
        );

        // Extract all unique hashes, domains, and IPs from results.
        //
        // NAN-5293: the field lists start from the canonical artifact list
        // (`prevalence::artifact_fields`, UDM + OCSF row keys: native columns
        // such as `process.file.hashes.sha256`, `query.hostname`,
        // `http_request.url.hostname`), then the UDM-only legacy aliases. The
        // pre-5293 OCSF lists resolved UDM concepts to `*_unified` ALIAS names
        // no result row carries, had no DNS query at all, and listed
        // `src_host`, which keyed a workstation's own name as a domain.
        let build = |kind: ArtifactKind, legacy: &[&str]| -> Vec<String> {
            row_keys(kind)
                .map(str::to_string)
                .chain(legacy.iter().map(|s| s.to_string()))
                .collect()
        };
        let hash_fields = build(
            ArtifactKind::Hash,
            &["service_hash", "service_dll_hash", "hash", "md5", "sha256", "sha1"],
        );
        let domain_fields = build(
            ArtifactKind::Domain,
            &[
                "dest_nt_domain",
                "src_nt_domain",
                "http_referrer_domain",
                "recipient_domain",
                "src_user_domain",
                "query_name",
                "dns_query",
                "hostname",
            ],
        );
        let ip_fields = build(
            ArtifactKind::Ip,
            &["client_ip", "server_ip", "nat_dest_ip", "nat_src_ip", "ip", "remote_ip", "target_ip"],
        );
        // First non-empty value of `field` in `row` (flat dotted key, nested
        // walk, or array element).
        let first = |row: &serde_json::Map<String, serde_json::Value>, field: &str| {
            row_values(row, field).into_iter().next()
        };

        let mut hashes: Vec<String> = Vec::new();
        let mut domains: Vec<String> = Vec::new();
        let mut ips: Vec<String> = Vec::new();

        for row in &results {
            // Try multiple hash field names
            for field in &hash_fields {
                if let Some(hash) = row.as_object().and_then(|o| first(o, field))
                {
                    hashes.push(hash.to_string());
                    break; // Only take first hash found
                }
            }

            // Try multiple domain field names (skip IP addresses, but collect them for IP prevalence)
            let mut found_domain = false;
            let mut found_ip_in_domain_field = false;
            for field in &domain_fields {
                if let Some(value) = row.as_object().and_then(|o| first(o, field))
                {
                    if value.parse::<std::net::IpAddr>().is_ok() {
                        // It's an IP in a domain field (e.g., dest_host: 193.32.162.159)
                        if !found_ip_in_domain_field {
                            ips.push(value.to_string());
                            found_ip_in_domain_field = true;
                        }
                    } else if !found_domain {
                        domains.push(value.to_string());
                        found_domain = true;
                    }
                }
            }

            // Try multiple IP field names (if we didn't already find an IP in domain fields)
            if !found_ip_in_domain_field {
                for field in &ip_fields {
                    if let Some(ip) = row.as_object().and_then(|o| first(o, field))
                    {
                        // Validate it's an IP address
                        if ip.parse::<std::net::IpAddr>().is_ok() {
                            ips.push(ip.to_string());
                            break; // Only take first IP found
                        }
                    }
                }
            }
        }

        // Deduplicate
        let unique_hashes: Vec<String> = hashes
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let unique_domains: Vec<String> = domains
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let unique_ips: Vec<String> = ips
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        tracing::debug!(
            "Prevalence enrichment: {} unique hashes, {} unique domains, {} unique IPs to query",
            unique_hashes.len(),
            unique_domains.len(),
            unique_ips.len()
        );

        // One dict-based call covers all three artifact kinds (the service
        // categorizes by `ArtifactType::detect` internally). This replaces
        // the previous `ceil(N/100) × 3` fan-out against the
        // `*_prevalence_agg` MergeTree tables.
        //
        // Map keys: lowercase for hash/domain (matches dict storage), raw
        // for IP. Caller-side lookups must lowercase hash/domain values.
        let mut hash_prevalence: std::collections::HashMap<String, PrevalenceData> =
            std::collections::HashMap::new();
        let mut domain_prevalence: std::collections::HashMap<String, PrevalenceData> =
            std::collections::HashMap::new();
        let mut ip_prevalence: std::collections::HashMap<String, PrevalenceData> =
            std::collections::HashMap::new();

        let mut combined: Vec<String> =
            Vec::with_capacity(unique_hashes.len() + unique_domains.len() + unique_ips.len());
        combined.extend(unique_hashes.iter().cloned());
        combined.extend(unique_domains.iter().cloned());
        combined.extend(unique_ips.iter().cloned());

        if !combined.is_empty() {
            match prevalence_service
                .get_bulk_prevalence_via_dict(&combined, time_window, artifact_scope)
                .await
            {
                Ok(data) => {
                    for d in data {
                        if d.artifact_type.is_hash() {
                            hash_prevalence.insert(d.artifact.clone(), d);
                        } else if d.artifact_type.is_domain() {
                            domain_prevalence.insert(d.artifact.clone(), d);
                        } else if d.artifact_type.is_ip() {
                            ip_prevalence.insert(d.artifact.clone(), d);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "Prevalence enrichment dict query failed: {}; rows will lack _prevalence",
                        e
                    );
                }
            }
        }

        // NAN-5718: re-check the dict's TRUE misses against the real-time
        // summary (a brand-new artifact is negative-cached for the dict
        // LIFETIME). Restricted lookups already read the source-attributed
        // summary, so their misses are final.
        if artifact_scope.is_unrestricted() {
            self.rescue_residual_enrichment(
                &unique_hashes,
                &unique_domains,
                &unique_ips,
                [&mut hash_prevalence, &mut domain_prevalence, &mut ip_prevalence],
                prevalence_service,
                time_window,
                query_id,
            )
            .await;
        }

        tracing::debug!(
            "Prevalence enrichment: got {} hash, {} domain, {} IP prevalence entries",
            hash_prevalence.len(),
            domain_prevalence.len(),
            ip_prevalence.len()
        );

        // Count how many results will get enriched
        let mut enriched_count = 0;

        // Enrich each result with prevalence data
        for row in &mut results {
            if let Some(obj) = row.as_object_mut() {
                let mut prevalence_info = serde_json::Map::new();
                let mut found_hash: Option<String> = None;
                let mut found_domain: Option<String> = None;
                let mut found_ip: Option<String> = None;

                // Try to find hash in multiple possible fields
                for field in &hash_fields {
                    if let Some(hash) = first(obj, field)
                    {
                        if let Some(data) = hash_prevalence.get(&hash.to_lowercase()) {
                            enriched_count += 1;
                            found_hash = Some(hash.to_string());
                            prevalence_info.insert(
                                "hash".to_string(),
                                serde_json::json!({
                                    "artifact": hash,
                                    "host_count": data.host_count,
                                    "total_occurrences": data.total_occurrences,
                                    "first_seen": data.first_seen.to_rfc3339(),
                                    "last_seen": data.last_seen.to_rfc3339(),
                                    "is_rare": data.is_rare,
                                    "prevalence_score": data.prevalence_score,
                                    "field_name": field, // Track which field the hash came from
                                }),
                            );
                            break;
                        }
                    }
                }

                // Try to find domain in multiple possible fields
                // If the field contains an IP address instead of a domain, fall back to IP prevalence
                for field in &domain_fields {
                    if let Some(value) = first(obj, field)
                    {
                        // Check if this is an IP address in a domain field (e.g., dest_host: 185.220.101.35)
                        if value.parse::<std::net::IpAddr>().is_ok() {
                            // It's an IP - try IP prevalence instead
                            if let Some(data) = ip_prevalence.get(value.as_str()) {
                                found_ip = Some(value.to_string());
                                prevalence_info.insert("ip".to_string(), serde_json::json!({
                                    "artifact": value,
                                    "host_count": data.host_count,
                                    "total_occurrences": data.total_occurrences,
                                    "first_seen": data.first_seen.to_rfc3339(),
                                    "last_seen": data.last_seen.to_rfc3339(),
                                    "is_rare": data.is_rare,
                                    "prevalence_score": data.prevalence_score,
                                    "field_name": field, // Track which field the IP came from (e.g., dest_host)
                                    "is_private": matches!(data.artifact_type, crate::prevalence::ArtifactType::IpAddressPrivate),
                                    "source": "domain_field_fallback", // Indicate this came from a domain field containing an IP
                                }));
                                enriched_count += 1;
                                break;
                            }
                        } else if let Some(data) =
                            domain_prevalence.get(&value.to_lowercase())
                        {
                            // It's a domain - use domain prevalence
                            found_domain = Some(value.to_string());
                            prevalence_info.insert(
                                "domain".to_string(),
                                serde_json::json!({
                                    "artifact": value,
                                    "host_count": data.host_count,
                                    "total_occurrences": data.total_occurrences,
                                    "first_seen": data.first_seen.to_rfc3339(),
                                    "last_seen": data.last_seen.to_rfc3339(),
                                    "is_rare": data.is_rare,
                                    "prevalence_score": data.prevalence_score,
                                    "field_name": field, // Track which field the domain came from
                                }),
                            );
                            enriched_count += 1;
                            break;
                        }
                    }
                }

                // Try to find IP in multiple possible fields (if not already found from domain field fallback)
                if found_ip.is_none() {
                    for field in &ip_fields {
                        if let Some(ip) = first(obj, field)
                        {
                            if let Some(data) = ip_prevalence.get(ip.as_str()) {
                                found_ip = Some(ip.to_string());
                                prevalence_info.insert("ip".to_string(), serde_json::json!({
                                    "artifact": ip,
                                    "host_count": data.host_count,
                                    "total_occurrences": data.total_occurrences,
                                    "first_seen": data.first_seen.to_rfc3339(),
                                    "last_seen": data.last_seen.to_rfc3339(),
                                    "is_rare": data.is_rare,
                                    "prevalence_score": data.prevalence_score,
                                    "field_name": field, // Track which field the IP came from
                                    "is_private": matches!(data.artifact_type, crate::prevalence::ArtifactType::IpAddressPrivate),
                                }));
                                enriched_count += 1;
                                break;
                            }
                        }
                    }
                }

                // Only add _prevalence field if we have data
                if !prevalence_info.is_empty() {
                    // Determine which prevalence type(s) we have and what artifact
                    let mut prevalence_types = Vec::new();
                    let mut prevalence_artifacts = Vec::new();

                    if prevalence_info.get("domain").is_some() {
                        prevalence_types.push("domain");
                        if let Some(domain) = &found_domain {
                            prevalence_artifacts.push(domain.clone());
                        }
                    }
                    if prevalence_info.get("hash").is_some() {
                        prevalence_types.push("hash");
                        if let Some(hash) = &found_hash {
                            // Truncate long hashes for display
                            let display_hash = if hash.len() > 16 {
                                format!(
                                    "{}...{}",
                                    crate::text_bounds::prefix_at_most(hash, 8),
                                    &hash[hash.floor_char_boundary(hash.len() - 8)..]
                                )
                            } else {
                                hash.clone()
                            };
                            prevalence_artifacts.push(display_hash);
                        }
                    }
                    if prevalence_info.get("ip").is_some() {
                        prevalence_types.push("ip");
                        if let Some(ip) = &found_ip {
                            prevalence_artifacts.push(ip.clone());
                        }
                    }

                    // Add prevalence_type field to indicate what artifact is being tracked
                    let prevalence_type = if prevalence_types.len() > 1 {
                        format!("{}", prevalence_types.join(", "))
                    } else {
                        prevalence_types.first().unwrap_or(&"unknown").to_string()
                    };
                    obj.insert(
                        "prevalence_type".to_string(),
                        serde_json::Value::String(prevalence_type),
                    );

                    // Add prevalence_artifact field to show the actual artifact value(s)
                    if !prevalence_artifacts.is_empty() {
                        obj.insert(
                            "prevalence_artifact".to_string(),
                            serde_json::Value::String(prevalence_artifacts.join(", ")),
                        );
                    }

                    // Also add top-level convenience fields for easier filtering
                    // This allows queries like: | where host_count < 3
                    // Priority: domain > hash > ip
                    let convenience_source = prevalence_info
                        .get("domain")
                        .or_else(|| prevalence_info.get("hash"))
                        .or_else(|| prevalence_info.get("ip"));

                    if let Some(source_data) = convenience_source {
                        if let Some(host_count) = source_data.get("host_count") {
                            obj.insert("host_count".to_string(), host_count.clone());
                        }
                        if let Some(is_rare) = source_data.get("is_rare") {
                            obj.insert("is_rare".to_string(), is_rare.clone());
                        }
                        if let Some(prevalence_score) = source_data.get("prevalence_score") {
                            obj.insert("prevalence_score".to_string(), prevalence_score.clone());
                        }
                        if let Some(first_seen) = source_data.get("first_seen") {
                            obj.insert("prevalence_first_seen".to_string(), first_seen.clone());
                            // Also write first_seen for backward compat, but only if event doesn't already have one
                            if !obj.contains_key("first_seen") {
                                obj.insert("first_seen".to_string(), first_seen.clone());
                            }
                        }
                        if let Some(last_seen) = source_data.get("last_seen") {
                            obj.insert("prevalence_last_seen".to_string(), last_seen.clone());
                            if !obj.contains_key("last_seen") {
                                obj.insert("last_seen".to_string(), last_seen.clone());
                            }
                        }
                        if let Some(total_occurrences) = source_data.get("total_occurrences") {
                            obj.insert("total_occurrences".to_string(), total_occurrences.clone());
                        }
                    }

                    // Insert the _prevalence object after extracting convenience fields
                    obj.insert(
                        "_prevalence".to_string(),
                        serde_json::Value::Object(prevalence_info),
                    );
                }
            }
        }

        tracing::debug!(
            "Prevalence enrichment: enriched {} results with prevalence data",
            enriched_count
        );

        // Log a sample of what the enriched data looks like - find an ACTUALLY enriched result
        let enriched_sample = results.iter().find(|r| {
            r.as_object()
                .map(|obj| obj.contains_key("_prevalence"))
                .unwrap_or(false)
        });

        if let Some(sample) = enriched_sample {
            if let Some(obj) = sample.as_object() {
                let has_host_count = obj.contains_key("host_count");
                let has_prevalence = obj.contains_key("_prevalence");
                let host_count_val = obj
                    .get("host_count")
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "N/A".to_string());
                let prevalence_keys: Vec<String> = obj
                    .get("_prevalence")
                    .and_then(|p| p.as_object())
                    .map(|p_obj| p_obj.keys().cloned().collect())
                    .unwrap_or_default();
                tracing::debug!(
                    "Sample enriched result: has_host_count={}, has_prevalence={}, host_count={}, prevalence_keys={:?}",
                    has_host_count, has_prevalence, host_count_val, prevalence_keys
                );
            }
        } else {
            tracing::debug!(
                "No enriched results found in sample (all {} results lack prevalence data)",
                results.len()
            );
        }

        Ok(results)
    }

    /// Restructure flat prevalence fields from JOIN query into nested _prevalence structure
    ///
    /// This is a fast, local-only operation that transforms the flat fields returned by
    /// the prevalence JOIN query into the expected nested format. No network calls are made.
    ///
    /// The JOIN query returns:
    /// - host_count, prevalence_first_seen, prevalence_last_seen, total_occurrences
    /// - is_rare, prevalence_score, prevalence_type, prevalence_artifact
    ///
    /// This function restructures them into:
    /// - Top-level: host_count, first_seen, last_seen, total_occurrences, is_rare, prevalence_score
    /// - Nested: _prevalence.{domain|hash|ip}.{host_count, first_seen, last_seen, ...}
    pub(crate) fn restructure_prevalence_fields_from_join(
        mut results: Vec<serde_json::Value>,
    ) -> Vec<serde_json::Value> {
        for row in &mut results {
            if let Some(obj) = row.as_object_mut() {
                // Get prevalence type to determine which nested key to use
                let prevalence_type = obj
                    .get("prevalence_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                // Skip if no prevalence data
                if prevalence_type.is_empty() {
                    continue;
                }

                // Extract values from flat fields
                let host_count = obj.get("host_count").cloned();
                let first_seen = obj.get("prevalence_first_seen").cloned();
                let last_seen = obj.get("prevalence_last_seen").cloned();
                let total_occurrences = obj.get("total_occurrences").cloned();
                let is_rare = obj.get("is_rare").cloned();
                let prevalence_score = obj.get("prevalence_score").cloned();
                let prevalence_artifact = obj.get("prevalence_artifact").cloned();

                // Keep prevalence_first_seen / prevalence_last_seen as-is (no rename)
                // but also write first_seen / last_seen as backward-compat aliases
                // if the event doesn't already have them
                if first_seen.is_some() && !obj.contains_key("first_seen") {
                    obj.insert("first_seen".to_string(), first_seen.clone().unwrap());
                }
                if last_seen.is_some() && !obj.contains_key("last_seen") {
                    obj.insert("last_seen".to_string(), last_seen.clone().unwrap());
                }

                // Build the nested _prevalence structure
                let mut prevalence_info = serde_json::Map::new();
                let mut type_obj = serde_json::Map::new();

                if let Some(hc) = &host_count {
                    type_obj.insert("host_count".to_string(), hc.clone());
                }
                if let Some(fs) = &first_seen {
                    type_obj.insert("first_seen".to_string(), fs.clone());
                }
                if let Some(ls) = &last_seen {
                    type_obj.insert("last_seen".to_string(), ls.clone());
                }
                if let Some(to) = &total_occurrences {
                    type_obj.insert("total_occurrences".to_string(), to.clone());
                }
                if let Some(ir) = &is_rare {
                    type_obj.insert("is_rare".to_string(), ir.clone());
                }
                if let Some(ps) = &prevalence_score {
                    type_obj.insert("prevalence_score".to_string(), ps.clone());
                }
                if let Some(pa) = &prevalence_artifact {
                    type_obj.insert("artifact".to_string(), pa.clone());
                }

                // Insert under the appropriate type key (domain, hash, or ip)
                if !type_obj.is_empty() {
                    prevalence_info
                        .insert(prevalence_type.clone(), serde_json::Value::Object(type_obj));
                    obj.insert(
                        "_prevalence".to_string(),
                        serde_json::Value::Object(prevalence_info),
                    );
                }
            }
        }

        results
    }

    /// Get prevalence artifacts for a search query
    ///
    /// This extracts distinct domains, hashes, and IPs from the logs matching the query,
    /// then looks up their prevalence data. This is more efficient than extracting from
    /// individual results since it queries distinct values directly from ClickHouse.
    ///
    /// `scope` (NAN-1799): the caller's source-scope deny-set is injected into
    /// the query text before SQL generation — the artifact scan below slices
    /// this query's WHERE out of the generated base SQL, so the exclusion
    /// rides along into the `matching_logs` CTE and a scoped caller cannot
    /// enumerate artifacts from denied sources.
    pub async fn get_prevalence_artifacts(
        &self,
        request: &SearchRequest,
        scope: &crate::auth::ScopeSet,
    ) -> Result<crate::prevalence::PrevalenceScatterData, SearchError> {
        use crate::prevalence::{PrevalenceScatterData, TimeWindow};
        // NAN-2219: the artifact half. The DISTINCT artifact extraction below
        // still runs under the full row-filter deny set via
        // `enforce_source_scope`, so a caller cannot enumerate artifacts out of
        // denied (or audit) LOG ROWS; only the prevalence numbers looked up for
        // the artifacts they legitimately extracted come from the artifact half.
        let artifact_scope = crate::auth::ArtifactScope::from_scope(scope);

        // Need ClickHouse for this operation
        let clickhouse = self.ch_client.as_ref().ok_or_else(|| {
            SearchError::SqlValidationError(
                "ClickHouse required for prevalence artifacts".to_string(),
            )
        })?;

        // NAN-1799: gate, then parse. Empty deny-set → text unchanged.
        let enforced_query = crate::search::query_processing::enforce_viewer_scope(
            &request.query,
            request.dataset.as_deref(),
            scope,
        )?;

        // Parse the query
        let query = parse_query(&enforced_query).map_err(convert_parse_error)?;
        let time_range = TimeRange::new(request.time_range.start, request.time_range.end);

        // Generate base WHERE clause using ClickHouse generator
        // A clone: generation state (incl. the NAN-5628 nested-CTE sequence)
        // is per generation, and this generator is shared.
        // NAN-5793 review: the deny-set rides on the generator, as on every
        // other nPL path, so an `| identity` build side or a `[dataset=risk …]`
        // subsearch inside the base search stays scoped.
        let base_sql = self
            .sql_generator(crate::query::GeneratorScope::viewer(scope))
            .generate(&query, &time_range)
            .map_err(|e| SearchError::SqlGenError(e.to_string()))?;

        // Extract the WHERE clause from the base SQL
        // NAN-2010 (F26/F27): ASCII-fold (length-preserving) so these offsets
        // stay valid for slicing the original strings; `to_lowercase()` is not
        // length-preserving and a multibyte user value could shift the offset
        // off a char boundary and panic.
        let where_clause = if let Some(where_pos) = base_sql.to_ascii_lowercase().find(" where ") {
            let after_where = &base_sql[where_pos + 7..];
            // Find end of WHERE (before ORDER BY or end of string)
            if let Some(order_pos) = after_where.to_ascii_lowercase().find(" order by") {
                after_where[..order_pos].to_string()
            } else {
                after_where.trim_end_matches(';').to_string()
            }
        } else {
            "1=1".to_string()
        };

        // Query to extract ALL distinct artifacts from matching logs
        // No limit on artifacts - batching handles any count
        // This ensures targeted searches (e.g., src_host="danslaptop") find all rare artifacts
        // NAN-1241: profile-aware table + column resolution. UDM resolves each UDM-semantic
        // field to the same bare literal (byte-identical SQL); OCSF resolves to the promoted
        // dotted column. Any concept the active schema doesn't map is skipped (its UNION-ALL
        // branch is dropped) rather than referencing a missing column (which 500s on OCSF).
        let profile = self.active_profile.as_ref();
        let logs_table = self.table_names.read(Self::logs_table_key(profile));

        // NAN-5293: the artifact columns come from the canonical artifact list
        // (`prevalence::artifact_fields`), shared with the JOIN, the in-memory
        // path, the drawer and `/api/prevalence/query-artifacts`. The pre-5293
        // list read `src_host` as a domain (`device.hostname` on OCSF, so every
        // workstation FQDN became a "domain") and had no HTTP URL hostnames.
        let columns = crate::prevalence::artifact_fields::ArtifactColumns::resolve(profile);
        let Some(artifacts_sql) = crate::prevalence::artifact_fields::scatter_artifacts_sql(
            &columns,
            &logs_table,
            &where_clause,
            100_000,
        ) else {
            // Nothing to extract under this schema → empty scatter data, no SQL.
            return Ok(PrevalenceScatterData {
                hash_points: Vec::new(),
                domain_points: Vec::new(),
                ip_points: Vec::new(),
                registered_domain_points: Vec::new(),
                src_ip_points: Vec::new(),
                web_src_ip_points: Vec::new(),
                process_points: Vec::new(),
                parent_child_points: Vec::new(),
                rarity_threshold: 3,
                product_state: None,
            });
        };

        tracing::debug!("Prevalence artifacts SQL: {}", artifacts_sql);

        // Execute the query. NAN-5793 review: verbatim (`query_raw`). The
        // nPL-rendered WHERE carries literals (user terms and the denied
        // source names `enforce_viewer_scope` put in the text), and the
        // statement has no client-side `?` binds, so a `?` or `?fields` in a
        // literal must not be read as one.
        let rows = clickhouse
            .query_raw(&artifacts_sql)
            .fetch_all::<(String, String)>()
            .await
            .map_err(|e| SearchError::SqlGenError(format!("ClickHouse query error: {}", e)))?;

        // Separate by type
        let mut domains: Vec<String> = Vec::new();
        let mut hashes: Vec<String> = Vec::new();
        let mut ips: Vec<String> = Vec::new();

        for (artifact_type, artifact) in rows {
            match artifact_type.as_str() {
                "domain" => domains.push(artifact),
                "hash" => hashes.push(artifact),
                "ip" => ips.push(artifact),
                _ => {}
            }
        }

        tracing::info!(
            "Extracted {} domains, {} hashes, {} IPs from query",
            domains.len(),
            hashes.len(),
            ips.len()
        );

        // Use prevalence service to get scatter data
        // Batch in chunks of 100 to respect MAX_BULK_ARTIFACTS limit
        if let Some(prevalence) = &self.prevalence_service {
            use crate::prevalence::PrevalenceScatterPoint;

            let time_window = TimeWindow::TwentyFourHours;
            let batch_size = 100;
            // A miss outside prevalence coverage is unknown, not zero hosts.
            let report = prevalence
                .coverage_report(
                    time_window,
                    crate::prevalence::coverage::CoverageSource::Live,
                    &artifact_scope,
                )
                .await;
            let state = {
                let mut kinds = Vec::new();
                for (asked, kind) in [
                    (!hashes.is_empty(), ArtifactKind::Hash),
                    (!domains.is_empty(), ArtifactKind::Domain),
                    (!ips.is_empty(), ArtifactKind::Ip),
                ] {
                    if asked {
                        kinds.push(kind);
                    }
                }
                report.combined(&kinds)
            };
            let point = |mut data: crate::prevalence::PrevalenceData| {
                report.apply(&mut data);
                PrevalenceScatterPoint::from(data)
            };

            // Process hashes in batches
            let mut hash_points: Vec<PrevalenceScatterPoint> = Vec::new();
            for chunk in hashes.chunks(batch_size) {
                let results = prevalence
                    .get_bulk_prevalence(chunk, time_window, &artifact_scope)
                    .await
                    .map_err(|e| SearchError::PrevalenceError(e.to_string()))?;
                hash_points.extend(results.into_iter().map(point));
            }

            // Process domains in batches
            let mut domain_points: Vec<PrevalenceScatterPoint> = Vec::new();
            for chunk in domains.chunks(batch_size) {
                let results = prevalence
                    .get_bulk_prevalence(chunk, time_window, &artifact_scope)
                    .await
                    .map_err(|e| SearchError::PrevalenceError(e.to_string()))?;
                domain_points.extend(results.into_iter().map(point));
            }

            // Process IPs in batches
            let mut ip_points: Vec<PrevalenceScatterPoint> = Vec::new();
            for chunk in ips.chunks(batch_size) {
                let results = prevalence
                    .get_bulk_prevalence(chunk, time_window, &artifact_scope)
                    .await
                    .map_err(|e| SearchError::PrevalenceError(e.to_string()))?;
                ip_points.extend(results.into_iter().map(point));
            }

            let config = prevalence.get_config().await;

            Ok(PrevalenceScatterData {
                hash_points,
                domain_points,
                ip_points,
                registered_domain_points: Vec::new(),
                src_ip_points: Vec::new(),
                web_src_ip_points: Vec::new(),
                process_points: Vec::new(),
                parent_child_points: Vec::new(),
                rarity_threshold: config.rarity_threshold,
                product_state: Some(state),
            })
        } else {
            // Return empty data if no prevalence service
            Ok(PrevalenceScatterData {
                hash_points: Vec::new(),
                domain_points: Vec::new(),
                ip_points: Vec::new(),
                registered_domain_points: Vec::new(),
                src_ip_points: Vec::new(),
                web_src_ip_points: Vec::new(),
                process_points: Vec::new(),
                parent_child_points: Vec::new(),
                rarity_threshold: 3,
                product_state: None,
            })
        }
    }
}

/// The per-artifact facts a prevalence FILTER compares against.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PrevalenceFacts {
    pub host_count: u64,
    pub first_seen: chrono::DateTime<chrono::Utc>,
}

impl PrevalenceFacts {
    /// Facts for a row with a known host count. An unknown count (`null`:
    /// prevalence does not cover the window) is a miss, and a miss fails every
    /// comparison: unknown must never pass a rarity filter as "zero hosts".
    pub(crate) fn known(data: &crate::prevalence::PrevalenceData) -> Option<Self> {
        Some(Self {
            host_count: data.host_count?,
            first_seen: data.first_seen,
        })
    }
}

/// One resolved `| prevalence <field> <op> <threshold>` comparison.
///
/// NAN-4372: `*_first_seen` conditions were parsed and then dropped on every
/// path (the in-memory filter returned its input, the JOIN pushdown emitted
/// no predicate), so `prevalence domain_first_seen > now() - 24h` returned
/// every row. The cutoff is resolved once per query (`now - duration`), and
/// a field/threshold pairing the parser never produces is an error rather
/// than a pass-through.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum PrevalenceComparison {
    /// `hash_prevalence` / `domain_prevalence` against a host count.
    HostCount(u64),
    /// `hash_first_seen` / `domain_first_seen` against an absolute instant.
    FirstSeen(chrono::DateTime<chrono::Utc>),
}

impl PrevalenceComparison {
    pub(crate) fn new(
        field: &PrevalenceField,
        threshold: &PrevalenceThreshold,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, SearchError> {
        match (field.is_timestamp_field(), threshold) {
            (false, PrevalenceThreshold::Count(n)) => Ok(Self::HostCount(*n)),
            (true, PrevalenceThreshold::Duration(duration)) => {
                let duration = chrono::Duration::from_std(*duration).map_err(|_| {
                    SearchError::PrevalenceError(format!(
                        "`prevalence {}` duration is out of range",
                        field.as_str()
                    ))
                })?;
                let cutoff = now.checked_sub_signed(duration).ok_or_else(|| {
                    SearchError::PrevalenceError(format!(
                        "`prevalence {}` duration is out of range",
                        field.as_str()
                    ))
                })?;
                Ok(Self::FirstSeen(cutoff))
            }
            (true, PrevalenceThreshold::Count(_)) => Err(SearchError::PrevalenceError(format!(
                "`prevalence {}` compares a timestamp: write `{} > now() - 24h`",
                field.as_str(),
                field.as_str()
            ))),
            (false, PrevalenceThreshold::Duration(_)) => {
                Err(SearchError::PrevalenceError(format!(
                    "`prevalence {}` compares a host count: write `{} < 5`",
                    field.as_str(),
                    field.as_str()
                )))
            }
        }
    }

    /// A miss (`None`) fails every comparison, for both kinds: see
    /// [`prevalence_passes_filter`].
    pub(crate) fn passes(
        &self,
        facts: Option<PrevalenceFacts>,
        operator: &PrevalenceOperator,
    ) -> bool {
        match self {
            Self::HostCount(threshold) => {
                prevalence_passes_filter(facts.map(|f| f.host_count), operator, *threshold)
            }
            Self::FirstSeen(cutoff) => {
                let Some(facts) = facts else {
                    return false;
                };
                let first_seen = facts.first_seen;
                match operator {
                    PrevalenceOperator::Lt => first_seen < *cutoff,
                    PrevalenceOperator::Lte => first_seen <= *cutoff,
                    PrevalenceOperator::Gt => first_seen > *cutoff,
                    PrevalenceOperator::Gte => first_seen >= *cutoff,
                    PrevalenceOperator::Eq => first_seen == *cutoff,
                    PrevalenceOperator::Ne => first_seen != *cutoff,
                }
            }
        }
    }
}

/// NAN-4372: the snapshot window a filter comparison reads. first_seen always
/// reads the 30d snapshot (a per-window snapshot's first_seen is only the
/// earliest sighting inside that window); host counts use `window=`.
pub(crate) fn lookup_window_for(
    comparison: &PrevalenceComparison,
    requested: crate::prevalence::TimeWindow,
) -> crate::prevalence::TimeWindow {
    match comparison {
        PrevalenceComparison::FirstSeen(_) => crate::prevalence::TimeWindow::ThirtyDays,
        PrevalenceComparison::HostCount(_) => requested,
    }
}

/// Decide whether a row whose looked-up prevalence host_count is `prevalence`
/// passes a `| prevalence <field> <op> <threshold>` filter condition.
///
/// `prevalence` is `None` when the artifact is ABSENT from the prevalence dict.
/// A dict miss means "common / not tracked" — the dict omits artifacts seen on
/// >=1000 hosts and masks the rest to the 9999 sentinel — it is NOT host_count
/// 0. A miss therefore fails EVERY comparison, mirroring the JOIN path where an
/// absent host_count (SQL NULL) is dropped by the WHERE. This keeps the
/// dict-path filter from inverting: a common artifact must never satisfy a
/// `host_count < N` rarity test just because it fell out of the dict.
pub(crate) fn prevalence_passes_filter(
    prevalence: Option<u64>,
    operator: &PrevalenceOperator,
    threshold: u64,
) -> bool {
    let Some(prevalence) = prevalence else {
        return false;
    };
    match operator {
        PrevalenceOperator::Lt => prevalence < threshold,
        PrevalenceOperator::Lte => prevalence <= threshold,
        PrevalenceOperator::Gt => prevalence > threshold,
        PrevalenceOperator::Gte => prevalence >= threshold,
        PrevalenceOperator::Eq => prevalence == threshold,
        PrevalenceOperator::Ne => prevalence != threshold,
    }
}

/// The artifact class a prevalence FILTER keys on (NAN-5293). Row keys and
/// their COALESCE order come from [`row_keys`], the same list
/// the pushdown's lookup keys resolve from.
pub(crate) fn prevalence_filter_kind(field: &PrevalenceField) -> ArtifactKind {
    match field {
        PrevalenceField::HashPrevalence | PrevalenceField::HashFirstSeen => ArtifactKind::Hash,
        PrevalenceField::DomainPrevalence
        | PrevalenceField::DomainFirstSeen
        | PrevalenceField::RegisteredDomainPrevalence
        | PrevalenceField::RegisteredDomainFirstSeen => ArtifactKind::Domain,
        PrevalenceField::IpPrevalence
        | PrevalenceField::IpFirstSeen
        | PrevalenceField::SrcIpPrevalence
        | PrevalenceField::SrcIpFirstSeen
        | PrevalenceField::WebSrcIpPrevalence
        | PrevalenceField::WebSrcIpFirstSeen => ArtifactKind::Ip,
        // Spool-only process variants are rejected by `is_clickhouse_supported()` before
        // ClickHouse filtering ever reaches this helper.
        PrevalenceField::ProcessPrevalence
        | PrevalenceField::ProcessFirstSeen
        | PrevalenceField::ParentChildPrevalence
        | PrevalenceField::ParentChildFirstSeen => ArtifactKind::Hash,
    }
}

/// COALESCE artifact extraction: the first non-empty `kind` value across the
/// canonical row keys, in order. Mirrors the SQL lookup key the pushdown
/// emits — a hash row falls back from `file.hashes.sha256` to the process
/// hash, then the parent-process hash.
pub(crate) fn extract_prevalence_artifact(
    row: &serde_json::Value,
    kind: ArtifactKind,
) -> Option<String> {
    first_row_artifact(row.as_object()?, kind).map(|(_, v)| v)
}

/// Map a single `| prevalence <field> <op> <threshold>` condition to a SQL predicate over
/// the windowed, dict-masked aliases the prevalence JOIN CTE computes (`_hp_*` for hash,
/// `_dp_*` for domain): `<field>_prevalence` compares `_*_host_count` to N, and
/// `<field>_first_seen` compares `_*_first_seen` to `now64(6) - <duration>`.
///
/// NAN-4372: first_seen conditions used to return None here and the caller dropped them,
/// so `prevalence domain_first_seen > now() - 24h` matched every row. Every valid
/// condition now yields a predicate, and a field/threshold pairing the parser never
/// produces is an error, never a silent drop.
///
/// NAN-1691: the `< 9999` presence guard makes a dict miss / out-of-window entry fail
/// every operator, mirroring `PrevalenceComparison::passes(None, …) == false` so the
/// pushdown yields the SAME row set as the in-memory filter. The first_seen form keeps
/// the same guard (a miss carries the `toDateTime64(0, 6)` default, which would otherwise
/// satisfy `< cutoff`).
///
/// NAN-1705 (D4b): this predicate is UNCHANGED — the rescue is applied one level
/// up, on the `_hp/_dp_*` projection aliases (see [`rescue_value_sql`]).
/// A rescued dict-blind artifact's aliases are rewritten to its TRUE fresh host_count and
/// first_seen in-SQL, so the predicate matches it directly here — and,
/// crucially, so does every downstream reference (the decoration CASEs, a user
/// `| where host_count < N`). No OR-branch, no post-query patch, no divergence.
pub(crate) fn prevalence_filter_condition_to_sql(
    cond: &crate::query::PrevalenceCondition,
) -> Result<String, SearchError> {
    use crate::query::{PrevalenceField, PrevalenceOperator};

    let prefix = match cond.field {
        PrevalenceField::HashPrevalence | PrevalenceField::HashFirstSeen => "_hp",
        PrevalenceField::DomainPrevalence | PrevalenceField::DomainFirstSeen => "_dp",
        PrevalenceField::RegisteredDomainPrevalence
        | PrevalenceField::RegisteredDomainFirstSeen
        | PrevalenceField::IpPrevalence
        | PrevalenceField::IpFirstSeen
        | PrevalenceField::SrcIpPrevalence
        | PrevalenceField::SrcIpFirstSeen
        | PrevalenceField::WebSrcIpPrevalence
        | PrevalenceField::WebSrcIpFirstSeen
        | PrevalenceField::ProcessPrevalence
        | PrevalenceField::ProcessFirstSeen
        | PrevalenceField::ParentChildPrevalence
        | PrevalenceField::ParentChildFirstSeen => {
            return Err(SearchError::PrevalenceError(format!(
                "`prevalence {}` is only supported on NanoStore (nano-spool); ClickHouse prevalence filters support hash_prevalence, domain_prevalence, hash_first_seen, and domain_first_seen.",
                cond.field.as_str()
            )));
        }
    };
    let op = match cond.operator {
        PrevalenceOperator::Lt => "<",
        PrevalenceOperator::Lte => "<=",
        PrevalenceOperator::Gt => ">",
        PrevalenceOperator::Gte => ">=",
        PrevalenceOperator::Eq => "=",
        PrevalenceOperator::Ne => "!=",
    };
    // `now` is only used to validate the pairing and the duration's range; the SQL
    // resolves the cutoff against ClickHouse's own clock.
    match PrevalenceComparison::new(&cond.field, &cond.threshold, chrono::Utc::now())? {
        PrevalenceComparison::HostCount(n) => Ok(format!(
            "({prefix}_host_count < 9999 AND {prefix}_host_count {op} {n})"
        )),
        PrevalenceComparison::FirstSeen(_) => {
            let crate::query::PrevalenceThreshold::Duration(duration) = cond.threshold else {
                unreachable!("PrevalenceComparison::FirstSeen is built only from a Duration");
            };
            let seconds = duration.as_secs();
            // NAN-4372: first_seen is judged against the 30d dict whatever
            // `window=` is (the lake path reads the 30d snapshot), so its
            // presence guard is 30d presence — a dict hit, i.e. a non-default
            // first_seen — not the window-masked host count. A miss carries
            // `toDateTime64(0, 6)`, which would otherwise satisfy `< cutoff`.
            Ok(format!(
                "({prefix}_first_seen > toDateTime64(0, 6) AND {prefix}_first_seen {op} subtractSeconds(now64(6), {seconds}))"
            ))
        }
    }
}

// ============================================================================
// NAN-1705 (D4b): fresh-prevalence rescue for dict-blind artifacts
// ============================================================================
//
// The prevalence dicts are COMPLEX_KEY_CACHE with LIFETIME(900–1800s)
// (clickhouse/130_memory_bound_dict_source_queries.sql). A brand-new artifact's
// FIRST dict lookup happens at ingest time — the `logs.prevalence_*`
// MATERIALIZED columns call dictGetOrDefault while the insert block's own
// summary-MV rows haven't landed yet — so the miss is negative-cached and every
// detection query for the next 15–30 minutes sees the 9999 sentinel. The `<
// 9999` presence guard then drops the row for every operator: a rarity rule is
// blind to an artifact exactly while it is newest (audit D4, scenario b).
//
// The rescue re-resolves the window's dict-missed keys against
// `*_prevalence_summary` — the dict's OWN source table, populated by
// insert-time MV chains (logs → *_prevalence_agg → *_prevalence_summary), i.e.
// real-time — using the dict source's exact contract:
//   - `host_count < 1000` (the dict source HAVING): common artifacts stay
//     excluded, so a masked-common artifact can never sneak into a rarity rule
//     (no behavior change for scenario-c style conditions);
//   - `last_seen >= <window cutoff>`: the same NAN-364 mask the dict path
//     applies at lookup time.
// A rescued artifact therefore behaves exactly as it would have if the dict
// had been refreshed at query time. Cold/empty summary ⇒ nothing rescued —
// identical to today (the D4a fail-loud dict monitor covers that scenario).
//
// This is deliberately NOT the full-universe agg JOIN (NAN-362 OOM,
// re-validated on Saturn 2026-07-06: 228M distinct IPs vs a 3 GiB per-query
// cap): the probe is bounded by the DISTINCT dict-missed keys of the base
// query's own window — structurally the common head + the brand-new trickle
// (Saturn: 400 distinct missed hashes in a 1h window; probe 0.5s) — and the
// summary GROUP BY is bounded by that IN-set.

/// Upper bound on DISTINCT missed keys the probe will consider. Bounds probe
/// work under pathological windows (e.g. a DGA storm producing an enormous
/// distinct-domain set). Artifacts beyond the cap are simply not rescued this
/// cycle — strictly no worse than the pre-NAN-1705 behavior (all dropped).
pub(crate) const PREVALENCE_RESCUE_MISS_KEY_CAP: usize = 50_000;

/// Upper bound on rescued artifacts PER ENTITY TYPE the probe returns.
///
/// NAN-5565: equal to [`PREVALENCE_RESCUE_MISS_KEY_CAP`], so this count can
/// never drop an artifact the probe examined: the rescued set of one type is a
/// subset of that type's distinct dict-missed keys, which the probe already
/// bounds at the miss-key cap. (It used to be 1000, a stand-in for a query-size
/// bound; the query size is now handled by the executor lifting
/// `max_query_size` for the query, so every rescued artifact is inlined.) At
/// this cap three entity types of sha256-length keys render about 17 MB of
/// SQL, which ClickHouse parses and runs in about a second.
pub(crate) const PREVALENCE_RESCUE_MAX_ARTIFACTS: usize = PREVALENCE_RESCUE_MISS_KEY_CAP;

/// ClickHouse's default `max_query_size`, re-exported for the explain note and
/// the size tests.
pub(crate) use crate::search::execution::clickhouse_executor::CLICKHOUSE_DEFAULT_MAX_QUERY_SIZE;

/// Host-count cutoff above which the dict source deliberately does not track
/// entities ("common"). Mirrors `HAVING host_count < 1000` in
/// clickhouse/130_memory_bound_dict_source_queries.sql — keep in lock-step.
pub(crate) const PREVALENCE_DICT_HOST_COUNT_CUTOFF: u64 = 1000;

/// An artifact the rescue probe re-verified against the real-time summary.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RescuedArtifact {
    /// Lowercased lookup key — matches the `_hash_lookup` / `_domain_lookup`
    /// aliases the pushdown computes (both are `lower(...)` expressions).
    pub artifact: String,
    /// Fresh 30d host_count from the summary (always `< 1000` by construction).
    pub host_count: u64,
    /// Fresh first/last-seen from the summary as Unix epoch MICROSECONDS
    /// (`toUnixTimestamp64Micro`), re-materialised in the projection via
    /// `fromUnixTimestamp64Micro` (see [`RescueAttr`]).
    ///
    /// NAN-5565: integers replace the NAN-1723 `fs_raw`/`ls_raw` strings. They
    /// are ~40% of the bytes of a `toDateTime64('…', 6)` literal, are
    /// timezone-independent (the string round trip re-parsed a `DateTime64(6,
    /// 'UTC')` summary value in the server timezone), and no field-name
    /// normaliser can rewrite them (`fs_us`/`ls_us` are integers, outside
    /// `convert_timestamps_to_iso8601`'s list).
    pub first_seen_us: i64,
    pub last_seen_us: i64,
    pub total_occurrences: u64,
}

/// Rescued artifacts per entity type. `hashes`/`domains` are reachable from the
/// `| prevalence <field> <op> N` FILTER form (which only supports hash/domain
/// count fields). `ips` is reachable ONLY via the `enrich=true` decoration —
/// `host_count = least(_dp, _ip, _hp)` includes the IP dimension, and there is
/// no `ip_prevalence` filter field — so an IP-rarity rule is necessarily
/// `... | prevalence enrich=true | where host_count < N` (NAN-1705 residual #2).
/// Empty by default — an empty rescue leaves the generated SQL byte-identical to
/// the pre-NAN-1705 output.
#[derive(Debug, Clone, Default)]
pub(crate) struct PrevalenceRescue {
    pub hashes: Vec<RescuedArtifact>,
    pub domains: Vec<RescuedArtifact>,
    pub ips: Vec<RescuedArtifact>,
    /// Rescuable artifacts left out by [`Self::cap_key_bytes`]: not evaluated
    /// this run, which makes the run PARTIAL (NAN-5565).
    pub dropped: usize,
}

/// NAN-5565: cap on the bytes of rescue KEYS inlined into one query (8 MiB).
/// The executor lifts `max_query_size` for the rescue, so this bounds parser
/// memory, not the parser limit. It holds ~123,000 sha256-length keys; a full
/// [`PREVALENCE_RESCUE_MAX_ARTIFACTS`] of hashes plus IPs plus ordinary
/// domains (~6 MB) fits, so it bites only for extreme windows (e.g. 50,000
/// rescued hashes AND 50,000 long domains).
pub(crate) const PREVALENCE_RESCUE_KEY_BYTE_CAP: usize = 8 * 1024 * 1024;

impl PrevalenceRescue {
    pub(crate) fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.domains.is_empty() && self.ips.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.hashes.len() + self.domains.len() + self.ips.len()
    }

    /// Bytes the rescued keys add to the query (quoted, with separators).
    pub(crate) fn key_bytes(&self) -> usize {
        [&self.hashes, &self.domains, &self.ips]
            .into_iter()
            .flatten()
            .map(rescued_key_bytes)
            .sum()
    }

    /// NAN-5565: keep the rescue's inlined keys within `cap` bytes, dropping
    /// the LEAST-rare artifacts across entity types. Ties at equal host_count
    /// interleave by position, so equal-rarity hashes, domains and IPs share
    /// the cap. Kept artifacts keep their order. Adds the number dropped to
    /// [`Self::dropped`] and returns it; the caller must make that loud.
    pub(crate) fn cap_key_bytes(&mut self, cap: usize) -> usize {
        if self.key_bytes() <= cap {
            return 0;
        }
        let mut ranked: Vec<(u64, usize, usize)> = [&self.hashes, &self.domains, &self.ips]
            .into_iter()
            .enumerate()
            .flat_map(|(entity, set)| {
                set.iter()
                    .enumerate()
                    .map(move |(pos, r)| (r.host_count, pos, entity))
            })
            .collect();
        ranked.sort_unstable();
        let mut keep = [
            vec![false; self.hashes.len()],
            vec![false; self.domains.len()],
            vec![false; self.ips.len()],
        ];
        let mut used = 0usize;
        for (_, pos, entity) in ranked {
            let set = match entity {
                0 => &self.hashes,
                1 => &self.domains,
                _ => &self.ips,
            };
            let cost = rescued_key_bytes(&set[pos]);
            if used + cost > cap {
                break;
            }
            used += cost;
            keep[entity][pos] = true;
        }
        let before = self.len();
        for (entity, set) in [&mut self.hashes, &mut self.domains, &mut self.ips]
            .into_iter()
            .enumerate()
        {
            let mut flags = keep[entity].iter();
            set.retain(|_| *flags.next().unwrap_or(&false));
        }
        let dropped = before - self.len();
        self.dropped += dropped;
        dropped
    }
}

/// Bytes one rescued key adds: its quoted literal plus a `, ` separator.
fn rescued_key_bytes(r: &RescuedArtifact) -> usize {
    rescue_key_literal(&r.artifact).len() + 2
}

fn rescue_key_literal(artifact: &str) -> String {
    format!("'{}'", crate::sql_hygiene::escape_sql_string(artifact))
}

/// Build the rescue-probe SQL for one entity type.
///
/// Shape (executed OUTSIDE the paginated executor, so its `GROUP BY` cannot
/// flip `is_aggregation_query` sniffing for the main query — the main query
/// only ever receives literal IN-lists):
///
/// 1. innermost: DISTINCT lookup keys over the rule's own base scan (bounded
///    by [`PREVALENCE_RESCUE_MISS_KEY_CAP`]), keeping only keys whose
///    dict-masked lookup is the 9999 sentinel (miss OR out-of-window — the
///    exact population the pushdown drops);
/// 2. middle: the dict source query scoped to those keys — summary GROUP BY
///    bounded by the IN-set;
/// 3. outer: the dict source's `host_count < 1000` contract plus the NAN-364
///    window mask on the FRESH `last_seen`, then rarest-first + capped so a
///    broad rule's rescue set stays bounded.
///
/// `dictGetOrDefault` here re-reads the same cache the main query will read
/// (poisoned negatives stay 9999 for their remaining LIFETIME), which is
/// exactly what makes the probe find them; it also pre-warms uncached keys for
/// the main query.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_prevalence_rescue_probe_sql(
    base_sql_no_order: &str,
    lookup_expr: &str,
    dict_name: &str,
    summary_table: &str,
    summary_key_col: &str,
    summary_host_count_col: &str,
    window_cutoff_sql: &str,
    // Extra summary predicate ANDed before the IN-clause (e.g. `is_private = 0`
    // for the IP summary, mirroring the ip dict source's `WHERE is_private = 0`).
    // Empty string for hash/domain. Must end with ` AND ` if non-empty.
    extra_summary_filter: &str,
) -> String {
    // NAN-1723: the outer alias names MUST NOT be `first_seen`/`last_seen`.
    // This probe's rows are read back through `execute_dynamic_query`, whose
    // `convert_timestamps_to_iso8601` post-processor rewrites any field literally
    // named `first_seen`/`last_seen` (among others). NAN-5565: the timestamps
    // now travel as epoch-microsecond integers (`fs_us`/`ls_us`), which no
    // normaliser touches and which re-materialise timezone-exactly via
    // `fromUnixTimestamp64Micro` in the main query. The INNER `min(first_seen)`
    // / `max(last_seen)` below reference the summary table's real columns.
    format!(
        r#"SELECT
    artifact,
    toUInt64(_hc) AS host_count,
    toUnixTimestamp64Micro(_fs) AS fs_us,
    toUnixTimestamp64Micro(_ls) AS ls_us,
    toUInt64(_occ) AS total_occurrences
FROM (
    SELECT
        {summary_key_col} AS artifact,
        toUInt16(least(9998, uniqMerge({summary_host_count_col}))) AS _hc,
        min(first_seen) AS _fs,
        max(last_seen) AS _ls,
        toUInt64(sum(total_count)) AS _occ
    FROM {summary_table}
    WHERE {extra_summary_filter}{summary_key_col} IN (
        SELECT _k FROM (
            SELECT DISTINCT {lookup_expr} AS _k FROM (
                {base_sql_no_order}
            )
            LIMIT {miss_key_cap}
        )
        WHERE _k IS NOT NULL AND _k != ''
          AND if(dictGetOrDefault('{dict_name}', 'last_seen', ifNull(_k, ''), toDateTime64(0, 6)) >= {window_cutoff_sql},
                 dictGetOrDefault('{dict_name}', 'host_count', ifNull(_k, ''), toUInt16(9999)),
                 toUInt16(9999)) = 9999
    )
    GROUP BY {summary_key_col}
)
WHERE _hc < {dict_cutoff} AND _ls >= {window_cutoff_sql}
ORDER BY _hc ASC
LIMIT {artifact_cap_plus_one}"#,
        summary_key_col = summary_key_col,
        summary_host_count_col = summary_host_count_col,
        summary_table = summary_table,
        extra_summary_filter = extra_summary_filter,
        lookup_expr = lookup_expr,
        base_sql_no_order = base_sql_no_order,
        miss_key_cap = PREVALENCE_RESCUE_MISS_KEY_CAP,
        dict_name = dict_name,
        window_cutoff_sql = window_cutoff_sql,
        dict_cutoff = PREVALENCE_DICT_HOST_COUNT_CUTOFF,
        // Rarest-first, capped IN-SQL so a broad rule's rescue set (Saturn: 6k+
        // rare IPs in a 1h `*|` window) can't blow past the artifact cap — and
        // the RAREST (most likely brand-new-malicious) win the slots, not
        // arbitrary ones. `+ 1` so `filter_rescued_artifacts` can SEE the
        // overflow and WARN (it truncates back to the cap), rather than the LIMIT
        // silently hiding that artifacts were dropped.
        artifact_cap_plus_one = PREVALENCE_RESCUE_MAX_ARTIFACTS + 1,
    )
}

/// NAN-1705 (D4b, residual #2): detect the `enrich=true | where <decorated> ...`
/// pattern that has the full blind spot but no `| prevalence` count condition to
/// drive the rescue, and derive the host_count threshold to bound the rescue set.
///
/// The `enrich=true` decoration exposes `host_count` / `is_rare` /
/// `prevalence_score` (all CASE expressions over `least(_dp, _ip, _hp)`). A
/// brand-new dict-blind row reads `least(9999,9999,9999)=9999`, so:
///   - `| where host_count < N` (or `<= N`, `= N`) → `9999 < N` false → DROPPED;
///   - `| where is_rare` / `is_rare = true` → CASE returns false → DROPPED.
/// Both silently lose the exact artifact the rule hunts.
///
/// Returns the count threshold to rescue up to (rescue artifacts whose real
/// count `<= threshold`, a superset — the in-SQL `| where` does the exact
/// filtering once the alias is transform-corrected). `None` ⇒ no such filter, so
/// NO probe runs and pure-decorate `enrich=true` stays byte-identical.
///
/// Deliberately NOT triggered by:
///   - `prevalence_score < X`: a masked row scores 0, and `0 < X` is TRUE, so the
///     row is KEPT (wrong score, not dropped) — no drop-bug, out of scope here;
///   - common-direction filters (`host_count > N`, `is_rare = false`): a masked
///     row passes those, a different (false-positive) bug, not this one.
pub(crate) fn decorated_filter_rescue_threshold(
    post_prevalence_commands: &[crate::query::Command],
    rarity_threshold: u64,
) -> Option<u64> {
    use crate::query::{Command, Comparator, EvalExpression, SearchExpr, Value};
    use std::collections::HashSet;

    fn decorated_field(field: &str) -> bool {
        matches!(
            field,
            "host_count"
                | "is_rare"
                | "prevalence_score"
                | "first_seen"
                | "last_seen"
                | "prevalence_first_seen"
                | "prevalence_last_seen"
                | "total_occurrences"
                | "prevalence_type"
                | "prevalence_artifact"
        )
    }

    fn eval_depends_on_decoration(
        expression: &EvalExpression,
        dependent_aliases: &HashSet<String>,
    ) -> bool {
        match expression {
            EvalExpression::Field(field) => {
                decorated_field(field) || dependent_aliases.contains(field)
            }
            EvalExpression::Literal(_) => false,
            EvalExpression::FunctionCall { args, .. } => args
                .iter()
                .any(|arg| eval_depends_on_decoration(arg, dependent_aliases)),
            EvalExpression::BinaryOp { left, right, .. } => {
                eval_depends_on_decoration(left, dependent_aliases)
                    || eval_depends_on_decoration(right, dependent_aliases)
            }
        }
    }

    let conservative_threshold = PREVALENCE_DICT_HOST_COUNT_CUTOFF.saturating_sub(1);

    // Walk a WHERE expression, collecting rescue thresholds from rare-direction
    // filters on decorated prevalence columns. AND/OR/Group are transparent —
    // rescuing a superset is safe, the in-SQL predicate filters exactly. `Not`
    // is OPAQUE (audit D4b, codex): it inverts the rare/common direction, so
    // descending into it would both fire spuriously on common-direction
    // negations (`NOT(host_count < N)` ⇒ `host_count >= N`, a masked row *passes*
    // — no drop-bug) and mis-handle rare-direction ones. Skipping `Not` keeps
    // the common-direction case byte-identical (no spurious probe). The
    // contrived rare-via-`Not` forms (`NOT(is_rare = false)`,
    // `NOT(host_count >= N)`) simply aren't rescued — write the un-negated form
    // (`is_rare`, `host_count < N`), which is fully covered.
    fn collect(
        expr: &SearchExpr,
        rarity_threshold: u64,
        conservative_threshold: u64,
        dependent_aliases: &HashSet<String>,
        out: &mut Vec<u64>,
    ) {
        match expr {
            SearchExpr::FieldFilter { field, op, value } => {
                match field.as_str() {
                    "host_count" => {
                        if matches!(op, Comparator::Lt | Comparator::Lte | Comparator::Eq) {
                            if let Value::Number(n) = value {
                                if *n >= 0.0 {
                                    // `< N` needs artifacts up to N-1; `<= N` / `= N` up to N.
                                    // Use ceil(N) as an inclusive upper bound (superset-safe).
                                    out.push(n.ceil() as u64);
                                }
                            }
                        }
                    }
                    "is_rare" => {
                        let truthy = match value {
                            Value::Bool(b) => *b,
                            Value::Number(n) => *n != 0.0,
                            Value::String(s) => {
                                let l = s.to_lowercase();
                                l == "true" || l == "1"
                            }
                            _ => false,
                        };
                        // is_rare = host_count < rarity_threshold, so rescue up to
                        // rarity_threshold - 1 (inclusive bound rarity_threshold-1).
                        if truthy && matches!(op, Comparator::Eq) {
                            out.push(rarity_threshold.saturating_sub(1).max(1));
                        }
                    }
                    // Timestamp/occurrence decorations become NULL/zero while
                    // a dict-negative artifact is masked. A direct predicate or
                    // an eval alias derived from any decoration therefore gets
                    // the conservative rarity-index superset; the outer WHERE
                    // still performs the exact arithmetic/comparison.
                    "first_seen"
                    | "last_seen"
                    | "prevalence_first_seen"
                    | "prevalence_last_seen"
                    | "total_occurrences" => out.push(conservative_threshold),
                    _ if dependent_aliases.contains(field) => out.push(conservative_threshold),
                    _ => {}
                }
            }
            SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
                collect(
                    a,
                    rarity_threshold,
                    conservative_threshold,
                    dependent_aliases,
                    out,
                );
                collect(
                    b,
                    rarity_threshold,
                    conservative_threshold,
                    dependent_aliases,
                    out,
                );
            }
            SearchExpr::Group(inner) => collect(
                inner,
                rarity_threshold,
                conservative_threshold,
                dependent_aliases,
                out,
            ),
            SearchExpr::EvalPredicate(expression)
            | SearchExpr::BooleanFunction(expression)
            | SearchExpr::FunctionFilter {
                function: expression,
                ..
            } if eval_depends_on_decoration(expression, dependent_aliases) => {
                out.push(conservative_threshold)
            }
            SearchExpr::FieldFunctionFilter {
                field, function, ..
            } if decorated_field(field)
                || dependent_aliases.contains(field)
                || eval_depends_on_decoration(function, dependent_aliases) =>
            {
                out.push(conservative_threshold)
            }
            SearchExpr::InList { field, .. }
                if decorated_field(field) || dependent_aliases.contains(field) =>
            {
                out.push(conservative_threshold)
            }
            // `Not` is opaque — see the direction-inversion note above.
            SearchExpr::Not(_) => {}
            _ => {}
        }
    }

    let mut thresholds: Vec<u64> = Vec::new();
    let mut dependent_aliases = HashSet::new();
    for cmd in post_prevalence_commands {
        match cmd {
            Command::Eval { assignments } => {
                for assignment in assignments {
                    if eval_depends_on_decoration(&assignment.expression, &dependent_aliases) {
                        dependent_aliases.insert(assignment.field.clone());
                    } else {
                        // Reassignment shadows the earlier value and must not
                        // retain stale prevalence dependency.
                        dependent_aliases.remove(&assignment.field);
                    }
                }
            }
            Command::Where { condition } => collect(
                condition,
                rarity_threshold,
                conservative_threshold,
                &dependent_aliases,
                &mut thresholds,
            ),
            _ => {}
        }
    }
    // Rescue the SUPERSET covering the loosest filter (the in-SQL WHERE narrows
    // per-condition), so the transform arrays stay minimal yet complete.
    thresholds.into_iter().max()
}

/// Parse probe rows (JSONEachRow via `execute_dynamic_query`) and keep only
/// artifacts whose FRESH host_count satisfies EVERY count condition of the
/// probe's entity type — the same `prevalence_passes_filter` the in-memory
/// path uses, so pushdown and fallback can't diverge on operator semantics.
/// Caps the output at [`PREVALENCE_RESCUE_MAX_ARTIFACTS`].
pub(crate) fn filter_rescued_artifacts(
    rows: Vec<serde_json::Value>,
    conditions: &[&crate::query::PrevalenceCondition],
) -> Vec<RescuedArtifact> {
    use crate::query::PrevalenceThreshold;

    // Tolerant u64 extraction: CH JSON formats may quote 64-bit integers
    // (output_format_json_quote_64bit_integers) depending on server config.
    fn get_u64(row: &serde_json::Value, key: &str) -> Option<u64> {
        match row.get(key)? {
            serde_json::Value::Number(n) => n.as_u64(),
            serde_json::Value::String(s) => s.parse().ok(),
            _ => None,
        }
    }
    fn get_i64(row: &serde_json::Value, key: &str) -> Option<i64> {
        match row.get(key)? {
            serde_json::Value::Number(n) => n.as_i64(),
            serde_json::Value::String(s) => s.parse().ok(),
            _ => None,
        }
    }

    let mut rescued: Vec<RescuedArtifact> = Vec::new();
    for row in rows {
        let Some(artifact) = row.get("artifact").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(host_count) = get_u64(&row, "host_count") else {
            continue;
        };
        let passes_all = conditions.iter().all(|cond| {
            let PrevalenceThreshold::Count(n) = cond.threshold else {
                // NAN-4372: first_seen conditions are not enforced here. The rescue
                // only has to be a SUPERSET: the pushed `_*_first_seen` predicate
                // narrows in-SQL over the transform-corrected alias.
                return true;
            };
            prevalence_passes_filter(Some(host_count), &cond.operator, n)
        });
        if !passes_all {
            continue;
        }
        if rescued.len() >= PREVALENCE_RESCUE_MAX_ARTIFACTS {
            tracing::warn!(
                cap = PREVALENCE_RESCUE_MAX_ARTIFACTS,
                "prevalence rescue: rescued-artifact cap hit; remaining dict-blind artifacts are not rescued this cycle"
            );
            break;
        }
        rescued.push(RescuedArtifact {
            artifact: artifact.to_string(),
            host_count,
            // NAN-1723 / NAN-5565: epoch-microsecond integers aliased away from
            // the names `execute_dynamic_query`'s normaliser rewrites. A
            // missing value reads as epoch 0, the dict default.
            first_seen_us: get_i64(&row, "fs_us").unwrap_or(0),
            last_seen_us: get_i64(&row, "ls_us").unwrap_or(0),
            total_occurrences: get_u64(&row, "total_occurrences").unwrap_or(0),
        });
    }
    rescued
}

/// Which fresh summary attribute a base_logs projection alias carries, so
/// [`rescue_value_sql`] emits a type-matching value array (its element type
/// must equal the dict-default it overrides).
#[derive(Debug, Clone, Copy)]
pub(crate) enum RescueAttr {
    /// `_*_host_count` — `UInt16` (dict default `toUInt16(9999)`).
    HostCount,
    /// `_*_first_seen` / `_*_last_seen` — `DateTime64(6)` (default `toDateTime64(0, 6)`),
    /// carried as epoch microseconds and re-materialised by `fromUnixTimestamp64Micro`.
    FirstSeen,
    LastSeen,
    /// `_*_total_occurrences` — `UInt64` (default `toUInt64(0)`).
    TotalOccurrences,
}

impl RescueAttr {
    /// One rescued artifact's value for this attribute as a bare array element
    /// (an integer; the array's `CAST` supplies the type).
    fn element(self, r: &RescuedArtifact) -> String {
        match self {
            // `host_count < 1000` by construction; clamp so the UInt16 CAST can
            // never overflow even on a malformed probe row.
            RescueAttr::HostCount => r.host_count.min(9998).to_string(),
            RescueAttr::FirstSeen => r.first_seen_us.to_string(),
            RescueAttr::LastSeen => r.last_seen_us.to_string(),
            RescueAttr::TotalOccurrences => r.total_occurrences.to_string(),
        }
    }

    fn array_type(self) -> &'static str {
        match self {
            RescueAttr::HostCount => "Array(UInt16)",
            RescueAttr::FirstSeen | RescueAttr::LastSeen => "Array(Int64)",
            RescueAttr::TotalOccurrences => "Array(UInt64)",
        }
    }
}

/// NAN-5565: the per-row rescue index for one entity type, emitted ONCE.
///
/// `transform(<match_key>, ['k1', …], range(1, n + 1), 0)` is the 1-based
/// position of the row's lookup key among the rescued keys, `0` when the key
/// was not rescued. `transform` builds a hash table over its constant key
/// array (`indexOf` scans it per row: 19 s vs 0.2 s for 1000 keys over 5M rows,
/// measured in clickhouse-local 26.11). The
/// four [`rescue_value_sql`] projections of that entity read their value by
/// this position, so each key is written into the SQL exactly once (the
/// NAN-1705 `transform(...)` form repeated every key list four times).
///
/// `match_key` always `ifNull(..)`s the lookup alias, so an empty/NULL key can
/// never match a rescued (non-empty) key. Returns `None` for an empty rescue.
pub(crate) fn rescue_index_sql(match_key: &str, rescued: &[RescuedArtifact]) -> Option<String> {
    if rescued.is_empty() {
        return None;
    }
    let keys = rescued
        .iter()
        .map(|r| rescue_key_literal(&r.artifact))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "transform({match_key}, [{keys}], range(1, {end}), 0)",
        end = rescued.len() + 1
    ))
}

/// Wrap a base_logs dict projection so NAN-1705 rescued keys resolve to their
/// FRESH value in-SQL.
///
/// `rescued` empty → `base_expr` is returned **unchanged** (byte-identical to
/// the pre-NAN-1705 projection, so an empty rescue leaves the whole generated
/// query byte-for-byte identical). Otherwise emits
/// `if(<idx> = 0, <base_expr>, arrayElement(CAST([v1, …], '<Array(T)>'), <idx>))`
/// where `<idx>` is the alias of the entity's [`rescue_index_sql`]: a rescued
/// key reads its fresh value, any other key falls through to `base_expr` (the
/// original dict-with-window-mask lookup).
///
/// Because the ALIAS itself carries the truth, the pushed predicate
/// (`{alias} < 9999 AND {alias} op N`), the decoration CASEs, AND any
/// downstream `| where host_count < N` all see the rescued value in
/// ClickHouse (NAN-1705 D4b, the downstream-decoration gap).
pub(crate) fn rescue_value_sql(
    base_expr: &str,
    idx_alias: &str,
    rescued: &[RescuedArtifact],
    attr: RescueAttr,
) -> String {
    if rescued.is_empty() {
        return base_expr.to_string();
    }
    let vals = rescued
        .iter()
        .map(|r| attr.element(r))
        .collect::<Vec<_>>()
        .join(", ");
    let value = format!(
        "arrayElement(CAST([{vals}], '{ty}'), {idx_alias})",
        ty = attr.array_type()
    );
    let value = match attr {
        RescueAttr::FirstSeen | RescueAttr::LastSeen => {
            format!("fromUnixTimestamp64Micro({value})")
        }
        RescueAttr::HostCount | RescueAttr::TotalOccurrences => value,
    };
    format!("if({idx_alias} = 0, {base_expr}, {value})")
}

#[cfg(test)]
mod tests;

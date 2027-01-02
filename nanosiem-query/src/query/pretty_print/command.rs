// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pretty-print implementation for commands.

use super::super::ast::*;
use super::helpers::{
    dataset_selector_str, format_duration, npl_call_or_field_only, npl_field_only,
    npl_field_only_list, npl_name, npl_name_list, npl_quoted_literal, npl_quoted_name, npl_sort_key,
    npl_wildcard_name, npl_word,
};
use super::PrettyPrint;

impl PrettyPrint for Command {
    fn pretty_print(&self) -> String {
        match self {
            Command::Stats {
                aggregations,
                group_by,
            } => {
                let aggs = aggregations
                    .iter()
                    .map(|a| a.pretty_print())
                    .collect::<Vec<_>>()
                    .join(", ");
                match group_by {
                    Some(fields) => format!("stats {} by {}", aggs, npl_name_list(fields)),
                    None => format!("stats {}", aggs),
                }
            }
            Command::Chart {
                aggregations,
                group_by,
            } => {
                let aggs = aggregations
                    .iter()
                    .map(|a| a.pretty_print())
                    .collect::<Vec<_>>()
                    .join(", ");
                match group_by {
                    Some(fields) => format!("chart {} by {}", aggs, npl_name_list(fields)),
                    None => format!("chart {}", aggs),
                }
            }
            Command::StreamStats {
                aggregations,
                group_by,
                current,
                window,
            } => {
                let aggs = aggregations
                    .iter()
                    .map(|a| a.pretty_print())
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut parts = vec!["streamstats".to_string()];
                if !*current {
                    parts.push("current=false".to_string());
                }
                if let Some(w) = window {
                    parts.push(format!("window={}", w));
                }
                parts.push(aggs);
                if let Some(fields) = group_by {
                    parts.push(format!("by {}", npl_name_list(fields)));
                }
                parts.join(" ")
            }
            Command::Where { condition } => {
                let search = super::search_expr::requires_search_spelling(condition);
                format!(
                    "{} {}",
                    if search { "search" } else { "where" },
                    super::search_expr::print_search_expr(condition, !search)
                )
            }
            Command::Sort { fields, limit } => {
                let field_strs: Vec<String> = fields
                    .iter()
                    .map(|sf| {
                        if sf.descending {
                            format!("-{}", npl_sort_key(&sf.field))
                        } else {
                            format!("+{}", npl_sort_key(&sf.field))
                        }
                    })
                    .collect();
                match limit {
                    Some(n) => format!("sort {} {}", n, field_strs.join(", ")),
                    None => format!("sort {}", field_strs.join(", ")),
                }
            }
            Command::Head { count } => {
                format!("head {}", count)
            }
            Command::Tail { count } => {
                format!("tail {}", count)
            }
            Command::Timechart {
                span,
                bins,
                aggregations,
                split_by,
                limit,
                useother,
                cont,
            } => {
                let aggs = aggregations
                    .iter()
                    .map(|a| a.pretty_print())
                    .collect::<Vec<_>>()
                    .join(", ");
                // Unresolved `bins=N` re-prints as written (NAN-3385).
                let span_str = match bins {
                    Some(n) => format!("bins={n}"),
                    None => format!("span={}", format_duration(*span)),
                };
                let mut result = if split_by.is_empty() {
                    format!("timechart {} {}", span_str, aggs)
                } else {
                    format!(
                        "timechart {} {} by {}",
                        span_str,
                        aggs,
                        npl_name_list(split_by)
                    )
                };
                if let Some(n) = limit {
                    result.push_str(&format!(" limit={}", n));
                }
                if !*useother {
                    result.push_str(" useother=false");
                }
                if *cont {
                    result.push_str(" cont=true");
                }
                result
            }
            Command::Table { fields } => {
                // Handle wildcard efficiently
                if fields.len() == 1 && fields[0].name == "*" && fields[0].alias.is_none() {
                    return "table *".to_string();
                }

                let field_strs = fields
                    .iter()
                    .map(|f| match &f.alias {
                        Some(alias) => {
                            format!("{} as {}", npl_wildcard_name(&f.name), npl_name(alias))
                        }
                        None => npl_wildcard_name(&f.name),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("table {}", field_strs)
            }
            Command::Rename { mappings } => {
                let renames = mappings
                    .iter()
                    .map(|m| format!("{} as {}", npl_name(&m.from), npl_name(&m.to)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("rename {}", renames)
            }
            Command::Lookup {
                table_name,
                event_field,
                key_field,
                output_fields,
                output_renames,
                output_new,
                case_insensitive,
            } => {
                // `<event field> AS <lookup key>` (the parser's grammar).
                let event = if event_field.is_empty() { key_field } else { event_field };
                let mut result = format!("lookup {} {}", npl_name(table_name), npl_field_only(event));
                if key_field != event {
                    result.push_str(&format!(" AS {}", npl_field_only(key_field)));
                }
                if let Some(fields) = output_fields {
                    // One field can be listed twice, with and without a new name.
                    let mut renames: Vec<_> = output_renames.iter().collect();
                    let fields = fields
                        .iter()
                        .map(|field| match renames.iter().position(|r| &r.from == field) {
                            Some(i) => {
                                let to = &renames.remove(i).to;
                                format!("{} AS {}", npl_name(field), npl_name(to))
                            }
                            None => npl_name(field),
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    result.push_str(&format!(
                        " {} {}",
                        if *output_new { "OUTPUTNEW" } else { "OUTPUT" },
                        fields
                    ));
                }
                if *case_insensitive {
                    result.push_str(" CASE_INSENSITIVE");
                }
                result
            }
            Command::Eval { assignments } => {
                let assigns = assignments
                    .iter()
                    .map(|a| format!("{} = {}", npl_name(&a.field), a.expression.pretty_print()))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("eval {}", assigns)
            }
            Command::Dedup { fields, keep_first } => {
                let mut result = format!("dedup {}", npl_name_list(fields));
                if !keep_first {
                    result.push_str(" keeplast=true");
                }
                result
            }
            Command::Bin {
                span,
                field,
                alias,
                window_type,
            } => {
                let span_str = match span {
                    BinSpan::Time(duration) => format!("span={}", format_duration(*duration)),
                    BinSpan::Numeric(value) => format!("span={}", value),
                    BinSpan::Bins(n) => format!("bins={}", n),
                };
                let mut result = format!("bin {}", span_str);
                // Add window type if not tumbling (default)
                match window_type {
                    WindowType::Tumbling => {}
                    WindowType::Hop { advance } => {
                        result.push_str(&format!(" hop={}", format_duration(*advance)));
                    }
                    WindowType::Sliding => {
                        result.push_str(" sliding");
                    }
                }
                if let Some(f) = field {
                    // Alone, these read as an option of `bin`.
                    let is_option = f.contains('=')
                        || ["as", "hop", "sliding"].iter().any(|w| f.eq_ignore_ascii_case(w));
                    let prefix = if is_option { "field=" } else { "" };
                    result.push_str(&format!(" {prefix}{}", npl_field_only(f)));
                }
                if let Some(a) = alias {
                    result.push_str(&format!(" as {}", npl_field_only(a)));
                }
                result
            }
            Command::Rex {
                field,
                pattern,
                mode,
            } => {
                // NAN-2006 (F5/F9): the rex pattern is re-emitted as a quoted
                // literal and re-parsed downstream, so it must not be able to
                // close the string and inject an ungated subsearch
                // (`x" | append [ source_type="audit" ]`).
                //
                // NAN-2241: a regex is not prose — characters must not be
                // silently removed from it. `npl_quoted_literal` picks the
                // delimiter the pattern cannot terminate instead of deleting
                // the pattern's own quotes, so `'"name":"(?<v>[^"]+)"'` reaches
                // ClickHouse intact rather than degrading to `[^]+` (which
                // matches nothing, silently returning zero rows).
                let mut result = "rex".to_string();
                match mode {
                    RexMode::Extract => {
                        if let Some(f) = field {
                            result.push_str(&format!(" field={}", npl_field_only(f)));
                        }
                        result.push(' ');
                        result.push_str(&super::helpers::npl_rex_quoted_literal(pattern));
                    }
                    RexMode::Sed {
                        pattern: sed_pat,
                        replacement,
                    } => {
                        // Canonical INLINE form: `rex mode=sed [field=…] 's/…/…/'`.
                        // The previous shape (`<pattern> mode=sed "s/<pat>/<repl>/"`)
                        // used the trailing-replacement syntax, so re-parsing put
                        // the WHOLE sed expression in the replacement slot — the
                        // pattern/replacement split was destroyed on every
                        // round-trip, silently (NAN-2241).
                        result.push_str(" mode=sed");
                        if let Some(f) = field {
                            result.push_str(&format!(" field={}", npl_field_only(f)));
                        }
                        // Pick a delimiter neither half contains so the
                        // `s<d>pat<d>repl<d>` split re-parses exactly
                        // (`parse_sed_expression` accepts any delimiter).
                        let delimiter = ['/', '|', '#', '@', '%', '!', ',', '~', '^']
                            .into_iter()
                            .find(|d| !sed_pat.contains(*d) && !replacement.contains(*d))
                            .unwrap_or('/');
                        result.push(' ');
                        result.push_str(&super::helpers::npl_rex_quoted_literal(&format!(
                            "s{d}{p}{d}{r}{d}",
                            d = delimiter,
                            p = sed_pat,
                            r = replacement
                        )));
                    }
                }
                result
            }
            Command::Fields { fields, keep } => {
                let prefix = if *keep { "" } else { "- " };
                let field_strs = fields
                    .iter()
                    .map(|f| npl_wildcard_name(f))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("fields {}{}", prefix, field_strs)
            }
            Command::Top {
                field,
                limit,
                by_fields,
                show_count,
                show_percent,
                inject_bounds,
            } => {
                let mut result = format!("top limit={} {}", limit, npl_name(field));
                if !by_fields.is_empty() {
                    result.push_str(&format!(" by {}", npl_name_list(by_fields)));
                }
                // NAN-3329: hosted search re-prints the query (source-scope
                // rewrite); dropping these flags re-enabled the columns.
                if !*show_count {
                    result.push_str(" showcount=false");
                }
                if !*show_percent {
                    result.push_str(" showperc=false");
                }
                if *inject_bounds {
                    // Internal token (NAN-1711 / audit D15): keeps the detection
                    // enrichment's canonical-window flag alive across the
                    // pretty_print → re-parse round-trip in evaluate_window.
                    result.push_str(" _bounds=true");
                }
                result
            }
            Command::Rare {
                field,
                limit,
                by_fields,
                show_count,
                show_percent,
                inject_bounds,
            } => {
                let mut result = format!("rare limit={} {}", limit, npl_name(field));
                if !by_fields.is_empty() {
                    result.push_str(&format!(" by {}", npl_name_list(by_fields)));
                }
                // NAN-3329: hosted search re-prints the query (source-scope
                // rewrite); dropping these flags re-enabled the columns.
                if !*show_count {
                    result.push_str(" showcount=false");
                }
                if !*show_percent {
                    result.push_str(" showperc=false");
                }
                if *inject_bounds {
                    // Internal token (NAN-1711 / audit D15) — see the `top` arm.
                    result.push_str(" _bounds=true");
                }
                result
            }
            Command::Transaction {
                fields,
                startswith,
                endswith,
                maxspan,
                maxevents,
            } => {
                let mut result = format!("transaction {}", npl_name_list(fields));
                // Parenthesize startswith/endswith so the round-trip (NAN-1342) re-parses:
                // a bare `startswith=login` lets the parser's greedy `search_expr` swallow the
                // following `endswith=…`/`maxspan=…` params; the `(…)` form is bounded.
                if let Some(expr) = startswith {
                    result.push_str(&format!(
                        " startswith=({})",
                        super::search_expr::print_search_expr(expr, true)
                    ));
                }
                if let Some(expr) = endswith {
                    result.push_str(&format!(
                        " endswith=({})",
                        super::search_expr::print_search_expr(expr, true)
                    ));
                }
                if let Some(span) = maxspan {
                    result.push_str(&format!(" maxspan={}", format_duration(*span)));
                }
                if let Some(max) = maxevents {
                    result.push_str(&format!(" maxevents={}", max));
                }
                result
            }
            Command::Fillnull { value, fields } => {
                let mut result = format!("fillnull value={}", npl_quoted_literal(value));
                if let Some(f) = fields {
                    result.push_str(&format!(" {}", npl_name_list(f)));
                }
                result
            }
            Command::Mvexpand { field, limit } => {
                let mut result = format!("mvexpand {}", npl_field_only(field));
                if let Some(l) = limit {
                    result.push_str(&format!(" limit={}", l));
                }
                result
            }
            Command::Spath {
                input,
                output,
                path,
            } => {
                let mut result = "spath".to_string();
                if let Some(i) = input {
                    result.push_str(&format!(" input={}", npl_field_only(i)));
                }
                if let Some(o) = output {
                    result.push_str(&format!(" output={}", npl_field_only(o)));
                }
                if let Some(p) = path {
                    result.push_str(&format!(" path={}", npl_name(p)));
                }
                result
            }
            Command::Append { subsearch, maxout } => {
                let mut result = "append".to_string();
                if let Some(mo) = maxout {
                    result.push_str(&format!(" maxout={}", mo));
                }
                result.push_str(&format!(" [{}]", subsearch.pretty_print()));
                result
            }
            Command::Join {
                join_type,
                fields,
                subsearch,
                max,
                overwrite,
                maxout,
                subsearch_dataset,
            } => {
                let mut result = "join".to_string();
                if *join_type != JoinType::Inner {
                    result.push_str(&format!(" type={}", join_type.as_str()));
                }
                // NAN-3335: the join parser takes `maxout=` before `max=`;
                // printing them the other way round made the source-scope
                // rewrite emit a query the parser rejects.
                if let Some(mo) = maxout {
                    result.push_str(&format!(" maxout={}", mo));
                }
                if *max != 1 {
                    result.push_str(&format!(" max={}", max));
                }
                if !*overwrite {
                    result.push_str(" overwrite=false");
                }
                // NAN-1562: render the cross-dataset selector inside the brackets.
                let ds_prefix = match subsearch_dataset {
                    Some(ds) => format!("dataset={} ", dataset_selector_str(*ds)),
                    None => String::new(),
                };
                result.push_str(&format!(
                    " {} [{}{}]",
                    npl_field_only_list(fields, ", "),
                    ds_prefix,
                    subsearch.pretty_print()
                ));
                result
            }
            Command::Format {
                maxresults,
                row_sep,
                col_sep,
            } => {
                let mut result = "format".to_string();
                if let Some(n) = maxresults {
                    result.push_str(&format!(" maxresults={}", n));
                }
                if row_sep != " OR " {
                    result.push_str(&format!(" row_sep={}", npl_quoted_literal(row_sep)));
                }
                if col_sep != " AND " {
                    result.push_str(&format!(" col_sep={}", npl_quoted_literal(col_sep)));
                }
                result
            }
            Command::Return { count, fields } => {
                format!("return {} {}", count, npl_field_only_list(fields, ", "))
            }
            Command::Risk {
                score,
                entity_field,
                factor,
                weight,
            } => {
                let score_str = match score {
                    RiskScoreExpr::Literal(s) => s.to_string(),
                    RiskScoreExpr::Dynamic(expr) => expr.pretty_print(),
                };
                let mut result = format!("risk score={}", score_str);
                if let Some(entity) = entity_field {
                    result.push_str(&format!(" entity={}", npl_field_only(entity)));
                }
                if let Some(f) = factor {
                    result.push_str(&format!(" factor={}", f.pretty_print()));
                }
                if let Some(w) = weight {
                    result.push_str(&format!(" weight={}", w));
                }
                result
            }
            Command::Prevalence {
                conditions,
                time_window,
                enrich,
            } => {
                // `prevalence hash_prevalence < 5 enrich=true` filters AND
                // enriches. Leaving the conditions out returned more rows.
                let mut result = "prevalence".to_string();
                for condition in conditions {
                    result.push_str(&format!(
                        " {} {}",
                        condition.field.as_str(),
                        condition.operator.as_str()
                    ));
                    match &condition.threshold {
                        PrevalenceThreshold::Count(n) => result.push_str(&format!(" {}", n)),
                        PrevalenceThreshold::Duration(d) => {
                            result.push_str(&format!(" now() - {}", format_duration(*d)));
                        }
                    }
                }
                if *enrich || conditions.is_empty() {
                    result.push_str(&format!(" enrich={enrich}"));
                }
                if let Some(tw) = time_window {
                    result.push_str(&format!(" window={}", tw.as_str()));
                }
                result
            }
            Command::Sample { limit } => {
                format!("sample {}", limit)
            }
            Command::Reverse => "reverse".to_string(),
            Command::EventStats {
                aggregations,
                group_by,
            } => {
                let agg_str = aggregations
                    .iter()
                    .map(|a| a.pretty_print())
                    .collect::<Vec<_>>()
                    .join(", ");
                match group_by {
                    Some(fields) => format!("eventstats {} by {}", agg_str, npl_name_list(fields)),
                    None => format!("eventstats {}", agg_str),
                }
            }
            Command::Sequence {
                group_by,
                maxspan,
                conditions,
                capture_fields,
            } => {
                let mut parts = vec![format!("sequence by {}", npl_name_list(group_by))];
                if let Some(span) = maxspan {
                    parts.push(format!("maxspan={}s", span.as_secs()));
                }
                if !capture_fields.is_empty() {
                    if maxspan.is_none() {
                        // `by a fields(x)` reads `fields` as another group-by
                        // name. `maxgap` is parsed and ignored, and it ends the
                        // group-by list.
                        parts.push("maxgap=1s".to_string());
                    }
                    parts.push(format!(
                        "fields({})",
                        npl_field_only_list(capture_fields, ", ")
                    ));
                }
                for condition in conditions {
                    parts.push(format!(
                        "[{}]",
                        super::search_expr::print_search_expr(condition, true)
                    ));
                }
                parts.join(" ")
            }
            Command::Funnel {
                group_by,
                window,
                steps,
            } => {
                let mut parts = vec![
                    format!("funnel by {}", npl_name_list(group_by)),
                    format!("window={}s", window.as_secs()),
                ];
                // Parenthesize each step condition (NAN-1342). `step1="action="login""`
                // (wrapping the printed condition in quotes) produces broken nested quotes
                // that fail the re-parse; `step1=(action="login")` round-trips cleanly.
                for (name, condition) in steps {
                    parts.push(format!(
                        "{}=({})",
                        npl_field_only(name),
                        super::search_expr::print_search_expr(condition, true)
                    ));
                }
                parts.join(" ")
            }
            Command::Anomaly {
                field,
                by_fields,
                threshold,
                method,
            } => {
                // Emit the field bare, not `field={field}` (NAN-1342): the field may be an
                // aggregation expression like `count()` or `sum(bytes)`, which the parser's
                // `field=` branch rejects (it expects a plain name). The bare form is matched
                // by the agg-first and bare-field branches, which accept both.
                let mut parts = vec![format!("anomaly {}", npl_call_or_field_only(field))];
                if !by_fields.is_empty() {
                    parts.push(format!("by {}", npl_field_only_list(by_fields, ", ")));
                }
                parts.push(format!("threshold={}", threshold));
                if *method != AnomalyMethod::ZScore {
                    let method_str = match method {
                        AnomalyMethod::ZScore => "zscore",
                        AnomalyMethod::Mad => "mad",
                    };
                    parts.push(format!("method={}", method_str));
                }
                parts.join(" ")
            }
            Command::InputLookup {
                url,
                format,
                key_field,
                timeout_secs,
                max_rows,
                cache_ttl_secs,
            } => {
                let mut parts = vec![format!("inputlookup url={}", npl_quoted_literal(&url.template))];
                if *format != InputLookupFormat::Json {
                    parts.push(format!("format={}", format.as_str()));
                }
                if let Some(key) = key_field {
                    parts.push(format!("key={}", npl_field_only(key)));
                }
                if *timeout_secs != 30 {
                    parts.push(format!("timeout={}", timeout_secs));
                }
                if *max_rows != 10000 {
                    parts.push(format!("max_rows={}", max_rows));
                }
                if *cache_ttl_secs != 300 {
                    parts.push(format!("cache_ttl={}", cache_ttl_secs));
                }
                parts.join(" ")
            }
            Command::Tree {
                parent_field,
                child_field,
                label_field,
                detail_field,
                prevalence_field,
                root_filter,
            } => {
                // Positional form: the parser's `tree <field>` syntax leaves `parent_field`
                // empty and sets child==label. Emitting the named form with an empty
                // `parent=` produces invalid nPL (`tree parent= child=…`) that fails the
                // round-trip re-parse (NAN-1342); emit the positional form instead.
                if parent_field.is_empty() {
                    let mut parts = vec![format!("tree {}", npl_field_only(child_field))];
                    if let Some(root) = root_filter {
                        parts.push(format!("root={}", npl_quoted_literal(root)));
                    }
                    return parts.join(" ");
                }
                let mut parts = vec![
                    "tree".to_string(),
                    format!("parent={}", npl_field_only(parent_field)),
                    format!("child={}", npl_field_only(child_field)),
                    format!("label={}", npl_field_only(label_field)),
                ];
                if let Some(detail) = detail_field {
                    parts.push(format!("detail={}", npl_field_only(detail)));
                }
                if let Some(prevalence) = prevalence_field {
                    parts.push(format!("prevalence={}", npl_field_only(prevalence)));
                }
                if let Some(root) = root_filter {
                    parts.push(format!("root={}", npl_quoted_literal(root)));
                }
                parts.join(" ")
            }
            Command::ResolveIdentity { field, max_age } => {
                let mut parts = vec!["resolve_identity".to_string()];
                if super::helpers::is_plain_field_name(field) {
                    if field != "src_ip" {
                        parts.push(format!("field={}", field));
                    }
                } else {
                    // Only the positional form takes a quoted name.
                    parts.push(npl_quoted_name(field));
                }
                let default_max_age = std::time::Duration::from_secs(24 * 3600);
                if *max_age != default_max_age {
                    let hours = max_age.as_secs() / 3600;
                    if hours > 0 && max_age.as_secs() % 3600 == 0 {
                        parts.push(format!("max_age={}h", hours));
                    } else {
                        parts.push(format!("max_age={}s", max_age.as_secs()));
                    }
                }
                parts.join(" ")
            }
            Command::Asset {
                identifier_field,
                sections,
                max_identity_age,
            } => {
                let mut parts = vec!["asset".to_string()];
                if let Some(field) = identifier_field {
                    parts.push(format!("field={}", npl_field_only(field)));
                }
                if let Some(sects) = sections {
                    let section_names: Vec<&str> = sects.iter().map(|s| s.as_str()).collect();
                    parts.push(format!("sections={}", section_names.join(",")));
                }
                let default_max_age = std::time::Duration::from_secs(14 * 24 * 3600);
                if *max_identity_age != default_max_age {
                    let days = max_identity_age.as_secs() / 86400;
                    if days > 0 && max_identity_age.as_secs() % 86400 == 0 {
                        parts.push(format!("max_age={}d", days));
                    } else {
                        let hours = max_identity_age.as_secs() / 3600;
                        if hours > 0 && max_identity_age.as_secs() % 3600 == 0 {
                            parts.push(format!("max_age={}h", hours));
                        } else {
                            parts.push(format!("max_age={}s", max_identity_age.as_secs()));
                        }
                    }
                }
                parts.join(" ")
            }
            Command::Cloud {
                group_by,
                show_mfa,
                provider,
                principal,
                account,
            } => {
                let mut parts = vec!["cloud".to_string()];
                if *group_by != CloudGroupBy::Service {
                    parts.push(format!("by={}", group_by.as_str()));
                }
                if *show_mfa {
                    parts.push("show_mfa=true".to_string());
                }
                if let Some(prov) = provider {
                    parts.push(format!("provider={}", npl_quoted_literal(prov)));
                }
                if let Some(p) = principal {
                    parts.push(format!("principal={}", npl_quoted_literal(p)));
                }
                if let Some(a) = account {
                    parts.push(format!("account={}", npl_quoted_literal(a)));
                }
                parts.join(" ")
            }
            Command::Lateral {
                seed_type,
                entity_field,
                max_hops,
                time_window,
                methods,
            } => {
                let mut parts = vec!["lateral".to_string()];
                if *seed_type != LateralSeedType::Auto {
                    parts.push(format!("seed={}", seed_type.as_str()));
                }
                if let Some(field) = entity_field {
                    parts.push(format!("entity={}", npl_field_only(field)));
                }
                if *max_hops != 4 {
                    parts.push(format!("maxhops={}", max_hops));
                }
                if let Some(window) = time_window {
                    parts.push(format!("window={}", format_duration(*window)));
                }
                if *methods != LateralMethod::all() {
                    let method_names: Vec<&str> = methods.iter().map(|m| m.as_str()).collect();
                    parts.push(format!("methods={}", method_names.join(",")));
                }
                parts.join(" ")
            }
            Command::Ai { prompt, max_rows } => {
                let mut parts = vec![format!("ai prompt={}", npl_quoted_literal(prompt))];
                if *max_rows != 100 {
                    parts.push(format!("max_rows={}", max_rows));
                }
                parts.join(" ")
            }
            Command::Output { destination } => {
                format!("output {}", npl_field_only(destination))
            }
            Command::Services => "services".to_string(),
            Command::Service { name } => format!("service {}", npl_word(name)),
            Command::Trace { trace_id } => format!("trace {}", npl_word(trace_id)),
            Command::Metric { name, service } => match service {
                Some(svc) => format!("metric {} service={}", npl_word(name), npl_word(svc)),
                None => format!("metric {}", npl_word(name)),
            },
            // NAN-1580: bare `retro` or `retro by <axis>`.
            Command::Retro { axis } => match axis {
                RetroAxis::Indicator => "retro".to_string(),
                other => format!("retro by {}", other.as_str()),
            },
            // NAN-1868: `baseline [host=|user=|ip="X"] [window=Nd] [dims=a,b]`.
            Command::Baseline {
                entity_type,
                entity_value,
                window,
                dims,
            } => {
                let mut parts = vec!["baseline".to_string()];
                if let (Some(t), Some(v)) = (entity_type, entity_value) {
                    parts.push(format!("{}={}", npl_field_only(t), npl_quoted_literal(v)));
                }
                let default_window = std::time::Duration::from_secs(7 * 24 * 3600);
                if *window != default_window {
                    parts.push(format!("window={}", format_duration(*window)));
                }
                if let Some(d) = dims {
                    parts.push(format!("dims={}", npl_field_only_list(d, ",")));
                }
                parts.join(" ")
            }
        }
    }
}

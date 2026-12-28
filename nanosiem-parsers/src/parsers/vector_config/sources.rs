// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source-specific Vector configuration generators.
//!
//! Generates TOML configuration blocks for different Vector source types:
//! Kafka, AWS S3/SQS, GCP Pub/Sub, and Splunk HEC.

use super::router_layout::RouterLayout;
use super::VectorConfigManager;
use crate::parsers::types::Parser;

impl VectorConfigManager {
    /// Generate source configuration for a parser
    ///
    /// For "routed" source type, no source is created - the parser takes input
    /// from the HTTP router (source_router.{parser_name}) instead.
    pub(super) fn generate_source_config(&self, parser: &Parser) -> (String, String) {
        let (config, input) = self.generate_unparked_source_config(parser);
        // NAN-5132 (two-phase activation): a parked router-fed parser reads the
        // never-matching slot filter, so its chain builds on every ingest host
        // while no event reaches it. Its route is left out of `source_router`
        // ([`Self::source_router_parsers`] keys on this input), so its source
        // types keep falling through to `generic` as before the deploy. The
        // parked filter exists only with fan-in slots; without them a hold is
        // never taken and this renders the source live.
        if parser.activation_parked
            && super::fanin_slots::enabled()
            && input == RouterLayout::Flat.input(&Self::safe_name(&parser.name))
        {
            return (config, super::fanin_slots::PARKED.to_string());
        }
        (config, input)
    }

    /// [`Self::generate_source_config`] for a parser in a deploy set: the
    /// router output it reads depends on the set's [`RouterLayout`].
    pub(super) fn generate_source_config_in(&self, parser: &Parser, layout: RouterLayout) -> (String, String) {
        let safe_name = Self::safe_name(&parser.name);
        let (config, input) = self.generate_source_config(parser);
        if input == RouterLayout::Flat.input(&safe_name) {
            return (config, layout.input(&safe_name));
        }
        (config, input)
    }

    /// Whether the parser reads `source_router`, or would once activated.
    pub(super) fn is_router_fed(&self, parser: &Parser) -> bool {
        let (_, input) = self.generate_unparked_source_config(parser);
        input == RouterLayout::Flat.input(&Self::safe_name(&parser.name))
    }

    /// [`Self::generate_source_config`] without the activation hold.
    fn generate_unparked_source_config(&self, parser: &Parser) -> (String, String) {
        let safe_name = Self::safe_name(&parser.name);

        // NAN-2267: `routed` is still matched by name because it is the only
        // arm that needs to be distinguished from "unknown label" for the
        // debug log below; everything else classifies through `transport_of`
        // so this list cannot drift from `parser_lane` / `parser_claimed_route`
        // again. It already did: those two omitted `s3` and `pubsub`, which are
        // accepted aliases, so a parser emitted here as a dispatch filter was
        // classified there as plain routed.
        match parser.source_type.as_str() {
            "routed" => {
                // Routed parsers take input from the HTTP source router
                // No source config needed - the transform will use source_router.{name}
                let router_input = format!("source_router.{}", safe_name);
                (String::new(), router_input)
            }
            st if matches!(super::router::transport_of(st), super::router::Transport::Fetch) => {
                // NAN-928: fetch-source parser bound to a deployed source
                // configuration via the "DISPATCH FROM" picker. Mirror the
                // HEC shape — `filter` on the source-config's routing
                // transform, condition matching the parser's `match_values`.
                // The user's source config owns the connection; this parser
                // only consumes its already-routed output.
                let filter_name = format!("{}_filter", safe_name);
                let Some(route_name) = parser.dispatch_route_name.as_deref() else {
                    // The render leaves an unrouted fetch parser out
                    // (`without_unroutable_parsers`, NAN-5789), so this is
                    // reached only by direct config-string generation. Keep it
                    // non-secret and source-free as a defense-in-depth fallback.
                    tracing::error!(
                        parser = %parser.name,
                        source_type = %parser.source_type,
                        "fetch parser has no source-configuration dispatch; refusing to emit a parser-owned source",
                    );
                    return (String::new(), format!("source_router.{}", safe_name));
                };
                let match_values: &[String] = parser.match_values.as_deref().unwrap_or(&[]);
                let config = self.generate_dispatch_route_filter(
                    &filter_name,
                    route_name,
                    match_values,
                    &parser.name,
                );
                (config, filter_name)
            }
            st if matches!(super::router::transport_of(st), super::router::Transport::SplunkHec) => {
                // NAN-921: HEC events arrive on the OOTB splunk_hec_ingest
                // source (`:8088`) declared in `config/vector/02-hec-source.toml`.
                // Per-parser HEC source declarations collided on the port and
                // blocked Vector reload. Instead, fan out from the user's
                // `splunk_hec_route` (the source-config routing transform)
                // through a per-parser filter on `.source_type`, so each
                // parser only sees the events its `match_values` declares.
                let filter_name = format!("{}_filter", safe_name);
                let match_values: &[String] = parser.match_values.as_deref().unwrap_or(&[]);
                let config =
                    self.generate_splunk_hec_filter(&filter_name, match_values, &parser.name);
                (config, filter_name)
            }
            st if matches!(super::router::transport_of(st), super::router::Transport::Otlp) => {
                // NAN-1528: OTLP events arrive on the OOTB `otlp_ingest` source
                // (gRPC :4317 / HTTP :4318) declared in
                // `config/vector/03-otlp-source.toml`. Like Splunk HEC (:8088),
                // a per-parser `opentelemetry` source would collide on those
                // ports and block Vector reload, so each OTLP parser instead
                // fans out from `otlp_logs_prep` (the OOTB source's normalized
                // logs output, which tags `.source_type = "otlp_log"`) through a
                // per-parser filter on `.source_type`. Traces/metrics bypass
                // parsers entirely — they go straight to the spans/metrics raw
                // ClickHouse tables and are mapped by a MATERIALIZED VIEW.
                let filter_name = format!("{}_filter", safe_name);
                let match_values: &[String] = parser.match_values.as_deref().unwrap_or(&[]);
                let config = self.generate_dispatch_route_filter(
                    &filter_name,
                    "otlp_logs_prep",
                    match_values,
                    &parser.name,
                );
                (config, filter_name)
            }
            "vector" => {
                // Vector-to-Vector source is handled at infrastructure level in 01-vector-source.toml
                // Events arrive with source_type already set by the upstream aggregator
                // Events flow through the router (which has vector_merge as input) for proper
                // source_type-based routing, just like HTTP ingestion events.
                let router_input = format!("source_router.{}", safe_name);
                (String::new(), router_input)
            }
            _ => {
                // Unknown source types default to routed (receive from HTTP source router)
                // This handles cases where source_type is a log type label (e.g., "apache_access")
                // rather than a Vector source type (e.g., "file", "syslog", "http")
                let router_input = format!("source_router.{}", safe_name);
                tracing::debug!(
                    "Parser '{}' has unrecognized source_type '{}', defaulting to routed",
                    parser.name,
                    parser.source_type
                );
                (String::new(), router_input)
            }
        }
    }

    /// Generate Splunk HEC source configuration
    ///
    /// Splunk's HTTP Event Collector (HEC) is a common log shipping protocol.
    /// Vector can act as a HEC endpoint to receive logs from any HEC-speaking forwarder.
    /// NAN-921: generate a Vector `filter` transform that consumes from
    /// `splunk_hec_route` (the OOTB HEC source's per-source-config routing
    /// transform output) and passes only events whose `.source_type` is in
    /// the parser's `match_values` list. Each HEC parser gets its own
    /// filter so each event lands in exactly one parser pipeline.
    ///
    /// Pre-NAN-921 this code generated a `[sources.<parser>_source]
    /// type = "splunk_hec" address = "0.0.0.0:8088"` block per parser,
    /// which collided with the OOTB `splunk_hec_ingest` source and any
    /// other imported HEC parser. Vector rejected the config with
    /// `Resource tcp 0.0.0.0:8088 is claimed by multiple components` and
    /// kept running on the last successful reload — meaning whichever
    /// parser bound :8088 first received ALL HEC traffic regardless of
    /// sourcetype.
    fn generate_splunk_hec_filter(
        &self,
        filter_name: &str,
        match_values: &[String],
        parser_name: &str,
    ) -> String {
        // NAN-4902: the filter always names `splunk_hec_route`, so the route
        // must exist before any HEC parser is rendered (fresh install: the HEC
        // source config is disabled and nothing has written it yet).
        let configs_dir = self.config_dir.join("sources").join("configs");
        if let Err(err) = super::hec_route::ensure_hec_route(&configs_dir) {
            tracing::error!(
                error = %err,
                dir = %configs_dir.display(),
                "could not write the splunk_hec_route passthrough; HEC parsers will not load"
            );
        }
        // NAN-5071: the token decides the source, whatever the transport. A
        // token bound to this HEC source that is presented on HTTP /ingest
        // (or another token-authenticated push lane) reaches `source_router`,
        // whose `<name>-token_bound` route hands it to this parser instead of
        // the raw `generic` catch-all (see
        // `VectorConfigManager::source_router_route_lines`).
        let condition = build_hec_filter_condition(match_values, parser_name);
        format!(
            "[transforms.{}]\n\
             type = \"filter\"\n\
             inputs = [\"{}\", \"source_router.{}\"]\n\
             condition = {}\n",
            filter_name,
            super::hec_route::SPLUNK_HEC_ROUTE,
            Self::token_bound_route(parser_name),
            super::parser_config::toml_basic_string(&condition),
        )
    }

    /// NAN-928: build a per-parser `filter` transform that consumes from an
    /// arbitrary source-config routing transform (`<safe_name>_route`).
    /// Generalises `generate_splunk_hec_filter` so fetch-source parsers
    /// bound to a Kafka / S3 / GCP source config via the DISPATCH FROM
    /// picker share the same shape — no per-parser owned Vector source,
    /// the source config alone holds the connection.
    fn generate_dispatch_route_filter(
        &self,
        filter_name: &str,
        route_name: &str,
        match_values: &[String],
        parser_name: &str,
    ) -> String {
        let condition = build_hec_filter_condition(match_values, parser_name);
        // NAN-4953 audit: a TOML basic string, so a `'` in a tenant match value
        // cannot end the literal (it used to be `condition = '...'`).
        format!(
            "[transforms.{}]\n\
             type = \"filter\"\n\
             inputs = [\"{}\"]\n\
             condition = {}\n",
            filter_name,
            route_name,
            super::parser_config::toml_basic_string(&condition),
        )
    }
}

/// Build the VRL condition for a HEC parser's filter transform. With no
/// `match_values` the claim falls back to the parser's safe name, exactly as
/// the router and the token route key do ([`nanosiem_core::vector_naming::claim_keys`]).
/// Each match value is escaped for safe interpolation into a VRL string
/// literal.
fn build_hec_filter_condition(match_values: &[String], parser_name: &str) -> String {
    let values = nanosiem_core::vector_naming::claim_keys(Some(match_values), parser_name);
    let list = values
        .iter()
        .map(|v| format!("\"{}\"", escape_vrl_string(v)))
        .collect::<Vec<_>>()
        .join(", ");
    // `to_string(.source_type) ?? ""` coerces a missing/non-string field to
    // an empty string so `includes` doesn't error and drop the event for
    // the wrong reason.
    format!("includes([{}], to_string(.source_type) ?? \"\")", list)
}

/// Escape a value for a VRL double-quoted string literal; one implementation
/// for every generator (`crate::parsers::vrl_safety::vrl_string_body`, NAN-5033).
pub(super) fn escape_vrl_string(s: &str) -> String {
    crate::parsers::vrl_safety::vrl_string_body(s)
}

#[cfg(test)]
mod hec_filter_tests {
    use super::*;

    /// NAN-921: filter condition for an apache parser whose match_values
    /// include the canonical name + legacy aliases. `includes` checks the
    /// event's `.source_type` against the list. Defensive `to_string ??`
    /// drops non-string source_types safely.
    #[test]
    fn build_filter_condition_lists_all_match_values() {
        let condition = build_hec_filter_condition(
            &[
                "apache_http_server".to_string(),
                "apache".to_string(),
                "apache_access".to_string(),
            ],
            "apache_http_server",
        );
        assert_eq!(
            condition,
            r#"includes(["apache_http_server", "apache", "apache_access"], to_string(.source_type) ?? "")"#
        );
    }

    /// Empty match_values list falls back to parser name — guards against
    /// edge case where a YAML has no match_values and the import flow
    /// didn't union (shouldn't happen post-NAN-920, defensive nonetheless).
    #[test]
    fn build_filter_condition_falls_back_to_parser_name_when_match_values_empty() {
        let condition = build_hec_filter_condition(&[], "some_parser");
        assert_eq!(
            condition,
            r#"includes(["some_parser"], to_string(.source_type) ?? "")"#
        );
    }

    /// Escape backslashes, double quotes, and embedded newlines so a
    /// malicious or malformed YAML can't break out of the VRL string
    /// literal. Defense-in-depth alongside upstream validation.
    #[test]
    fn build_filter_condition_escapes_dangerous_chars() {
        let condition = build_hec_filter_condition(
            &[r#"weird"\value"#.to_string(), "with\nnewline".to_string()],
            "p",
        );
        assert!(
            condition.contains(r#""weird\"\\value""#),
            "got: {condition}"
        );
        assert!(condition.contains(r#""with\nnewline""#), "got: {condition}");
        assert!(
            !condition.contains('\n'),
            "literal newline leaked: {condition}"
        );
    }
}

// =============================================================================
// NAN-928: dispatch-source-based parser generation
// =============================================================================
//
// Pre-NAN-928 the parser-generator's kafka/aws_s3/gcp_pubsub branches always
// emitted a parser-owned Vector source, ignoring the "DISPATCH FROM" picker
// that the UI showed for fetch-source imports. Result: a parser imported
// against a Kafka source-config would try to connect to localhost:9092 with
// default topics, while the user's correctly-configured source-config
// streamed events into source_router that no parser was wired to.
//
// These tests pin the new behavior:
//   - When `dispatch_route_name` is `Some`, the kafka/aws_s3/gcp_pubsub
//     branches emit a `filter` on that route (same shape as HEC), not a
//     parser-owned source.
//   - When `None`, never emit a parser-owned transport. Deployment resolution
//     rejects that state; direct generation remains source-free.

#[cfg(test)]
mod dispatch_source_tests {
    use super::*;
    use crate::parsers::types::Parser;
    use chrono::Utc;
    use uuid::Uuid;

    fn make_parser(source_type: &str, dispatch_route: Option<&str>) -> Parser {
        Parser {
            activation_parked: false,
            id: Uuid::new_v4(),
            name: "Apache HTTP Server".to_string(),
            description: None,
            source_type: source_type.to_string(),
            parser_vrl: String::new(),
            output_fields: None,
            feed_id: None,
            dispatch_source_config_id: dispatch_route.map(|_| Uuid::new_v4()),
            dispatch_route_name: dispatch_route.map(|s| s.to_string()),
            enabled: true,
            validated: true,
            validation_error: None,
            category: None,
            vendor: None,
            product: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            match_values: Some(vec!["apache_access".to_string(), "apache".to_string()]),
            sampling_ratio: None,
            sampling_exclude_condition: None,
            extension_vrl: None,
            extension_enabled: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn run_generator(parser: &Parser) -> (String, String) {
        let mgr = VectorConfigManager::with_defaults();
        mgr.generate_source_config(parser)
    }

    /// Kafka parser bound to a deployed source config emits a `filter` on
    /// that source-config's route — no parser-owned Kafka source.
    #[test]
    fn kafka_with_dispatch_route_emits_filter_not_owned_source() {
        let parser = make_parser("kafka", Some("nan884_smoke_sasl_plaintext_route"));
        let (config, input_name) = run_generator(&parser);

        assert!(
            config.contains("type = \"filter\""),
            "expected filter transform, got:\n{config}",
        );
        assert!(
            config.contains("inputs = [\"nan884_smoke_sasl_plaintext_route\"]"),
            "expected filter inputs pointing at the dispatch route, got:\n{config}",
        );
        assert!(
            !config.contains("type = \"kafka\""),
            "must NOT emit a parser-owned kafka source, got:\n{config}",
        );
        assert!(
            !config.contains("bootstrap_servers"),
            "must NOT carry connection config — source-config owns it, got:\n{config}",
        );
        assert!(
            input_name.ends_with("_filter"),
            "input chain name should reference the filter transform, got: {input_name}",
        );
    }

    /// Same shape for AWS S3 dispatch-bound parsers.
    #[test]
    fn aws_s3_with_dispatch_route_emits_filter_not_owned_source() {
        let parser = make_parser("aws_s3", Some("audit_bucket_route"));
        let (config, _input) = run_generator(&parser);
        assert!(config.contains("inputs = [\"audit_bucket_route\"]"));
        assert!(!config.contains("type = \"aws_s3\""));
        assert!(!config.contains("queue_url"));
    }

    /// Same shape for GCP Pub/Sub.
    #[test]
    fn gcp_pubsub_with_dispatch_route_emits_filter_not_owned_source() {
        let parser = make_parser("gcp_pubsub", Some("gcp_audit_route"));
        let (config, _input) = run_generator(&parser);
        assert!(config.contains("inputs = [\"gcp_audit_route\"]"));
        assert!(!config.contains("type = \"gcp_pubsub\""));
        assert!(!config.contains("project ="));
    }

    /// A Kafka parser with no dispatch route must never recreate the removed
    /// parser-owned transport path.
    #[test]
    fn kafka_without_dispatch_route_never_emits_owned_source() {
        let parser = make_parser("kafka", None);
        let (config, input) = run_generator(&parser);
        assert!(
            !config.contains("type = \"kafka\""),
            "must not emit a parser-owned kafka source, got:\n{config}",
        );
        assert!(
            !config.contains("bootstrap_servers"),
            "must not carry embedded connection config, got:\n{config}",
        );
        assert!(
            !config.contains("type = \"filter\""),
            "must NOT emit a filter when no dispatch route is bound, got:\n{config}",
        );
        assert_eq!(input, "source_router.apache_http_server");
    }

    /// NAN-1528: an `opentelemetry` parser fans out from the OOTB
    /// `otlp_logs_prep` output via a per-parser filter — it must NOT declare
    /// its own `opentelemetry` source (that would collide on :4317/:4318 and
    /// block Vector reload, same failure class as the pre-NAN-921 HEC bug).
    #[test]
    fn opentelemetry_parser_emits_filter_on_otlp_logs_prep_not_owned_source() {
        for source_type in ["opentelemetry", "otlp"] {
            let parser = make_parser(source_type, None);
            let (config, input_name) = run_generator(&parser);
            assert!(
                config.contains("type = \"filter\""),
                "expected filter transform for {source_type}, got:\n{config}",
            );
            assert!(
                config.contains("inputs = [\"otlp_logs_prep\"]"),
                "expected filter to consume otlp_logs_prep for {source_type}, got:\n{config}",
            );
            assert!(
                !config.contains("type = \"opentelemetry\""),
                "must NOT emit a parser-owned opentelemetry source for {source_type}, got:\n{config}",
            );
            assert!(
                !config.contains("4317") && !config.contains("4318"),
                "must NOT carry OTLP port config — OOTB source owns it, got:\n{config}",
            );
            assert!(
                input_name.ends_with("_filter"),
                "input chain name should reference the filter transform, got: {input_name}",
            );
        }
    }

    /// The filter condition still matches against `.source_type` using the
    /// parser's `match_values`, identical to the HEC behavior — so any
    /// source_type the source-config routing rule sets will reach the
    /// parser as long as it's in `match_values`.
    #[test]
    fn dispatch_filter_condition_matches_source_type_against_match_values() {
        let parser = make_parser("kafka", Some("kafka_route_x"));
        let (config, _input) = run_generator(&parser);
        // NAN-4953 audit: emitted as a TOML basic string; read it back.
        let doc: toml::Table = toml::from_str(&config).expect("valid TOML");
        let condition = doc["transforms"]["apache_http_server_filter"]["condition"].as_str().unwrap();
        assert_eq!(
            condition,
            r#"includes(["apache_access", "apache"], to_string(.source_type) ?? "")"#,
            "expected source_type filter condition, got:\n{config}",
        );
    }
}

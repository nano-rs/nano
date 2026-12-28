// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser-level Vector configuration generation.
//!
//! Generates complete TOML configuration for individual parsers,
//! including source routing, VRL transform, and output transform blocks.

use super::sources::escape_vrl_string;
use super::router_layout::RouterLayout;
use super::VectorConfigManager;
use crate::parsers::types::Parser;

/// Sanitise a parser name for inclusion inside a one-line TOML comment.
///
/// TOML comments run from `#` to the next newline, so a name containing a
/// literal `\n` or `\r` would close the comment and let downstream text be
/// parsed as TOML structure (a fresh `[sinks.X]`, an `inputs = ...` line, …).
/// `vector validate` catches *malformed* injected blocks but not *valid* ones.
/// We strip CR/LF (replace with `\\n` / `\\r` literals so the original intent
/// is still legible) and ASCII C0/DEL controls. NAN-942.
fn safe_for_toml_comment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            // ASCII C0 (except already-handled \n and \r) and DEL
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// A TOML basic string carrying `value` byte-for-byte. serde_json leaves DEL
/// raw, which TOML basic strings forbid (NAN-3454 / NAN-4919).
pub(crate) fn toml_basic_string(value: &str) -> String {
    serde_json::to_string(value)
        .expect("string serialization")
        .replace('\u{7f}', "\\u007f")
}

/// The VRL a remap runs for `source`: a stored processing plan compiles to
/// its program; plain VRL is returned unchanged. An invalid plan renders an
/// explicit abort so every event takes the parse-failure path; the deploy
/// guard refuses such a document before it is written.
fn runtime_vrl(source: &str) -> (String, bool) {
    let plan = source.starts_with(crate::parsers::pipe::HEADER);
    let vrl = crate::parsers::pipe::runtime_program(source)
        .unwrap_or_else(|_| "abort # invalid processing plan".into());
    (vrl, plan)
}

/// NAN-1246: the OCSF-fork `_ocsf_prepare` VRL — shapes the `ocsf_logs` row
/// `{event, timestamp, source_type}` from an OCSF event root. Kept as a const so
/// it's directly VRL-compile-tested (Rust can't see inside the embedded `source`
/// string literal — a syntax slip would only surface at Vector runtime; NAN-667).
/// `%source_type` is the upstream-stashed routing key (the parser's
/// `. = {OCSF object}` wiped the root); `time` is OCSF epoch-ms.
pub(super) const OCSF_PREPARE_VRL: &str = concat!(
    r#"# NAN-5340: an HEC object event's sibling keys (stashed in metadata by
# hec_normalize) for a text parser that read only its `message`. They land
# under `unmapped` and never replace a key the parser set. A JSON-input parser
# received them in its payload; its `_hec_payload` step cleared the stash.
# NAN-5352: merged BEFORE the credential redaction below, so a sibling such as
# `Authorization` is removed like any other credential field.
nano_hec_event = %nano_hec_event
if is_object(nano_hec_event) && (is_object(.unmapped) || .unmapped == null) {
    nano_unmapped = object(.unmapped) ?? {}
    for_each(object!(nano_hec_event)) -> |nano_key, nano_value| {
        if !includes(["message", "parse_error", "parse_fallback", "parse_failure", "claimed_source_type"], nano_key) && (get(nano_unmapped, [nano_key]) ?? null) == null {
            nano_unmapped = set!(nano_unmapped, [nano_key], nano_value)
        }
    }
    if length(nano_unmapped) > 0 { .unmapped = nano_unmapped }
}
# NAN-5891: the HEC metadata ends here; none of it is carried into the disk
# buffer in front of ClickHouse.
del(%nano_hec_record)
del(%nano_hec_event)
del(%nano_hec)
"#,
    credential_field_redaction_vrl!(),
    ingest_transport_strip_vrl!(),
    source_timezone_strip_vrl!(),
    r#"ocsf_event = .
time_ms = to_int(.time) ?? 0
skew_seconds = to_int(get_env_var("NANO_FUTURE_TIMESTAMP_SKEW_SECONDS") ?? "86400") ?? 86400
if skew_seconds < 0 { skew_seconds = 86400 }
now_ts = now()
now_seconds = to_unix_timestamp!(now_ts)
ts = now_ts
# Compare the raw epoch integer before constructing a timestamp. A vendor that
# accidentally sends nanoseconds (or another out-of-range scale) must clamp,
# not abort this remap and drop the event.
max_future_ms = (now_seconds + skew_seconds) * 1000
if time_ms > 0 && time_ms <= max_future_ms {
    parsed_ts, ts_err = from_unix_timestamp(time_ms, unit: "milliseconds")
    if ts_err == null { ts = parsed_ts }
}
src_type = downcase(to_string(%source_type) ?? "unknown")
if src_type == "" { src_type = "unknown" }
if is_object(ocsf_event) && (to_string(ocsf_event.metadata.log_source) ?? "") == "" { ocsf_event.metadata.log_source = src_type }
# NAN-4912: a token-bound sender's differing claim (stashed in metadata by the
# ingest lanes) survives the parser's root replacement under `unmapped`.
claimed = to_string(%nano_claimed_source_type) ?? ""
if claimed != "" && is_object(ocsf_event) { ocsf_event.unmapped.claimed_source_type = claimed }
"#,
    // NAN-5846: after the HEC sibling merge above, so a sibling cannot forge it.
    ingest_provenance_vrl!(),
    nesting_depth_limit_vrl!("ocsf_event", r#"["unmapped", "nano_nesting_truncated"]"#),
    // NAN-5849: HEC siblings and parser output can spell one path twice.
    json_path_collision_vrl!("ocsf_event"),
    r#". = { "event": ocsf_event, "timestamp": format_timestamp!(ts, "%Y-%m-%d %H:%M:%S%.3f"), "source_type": src_type, "future_timestamp_skew_seconds": skew_seconds }"#
);

/// NAN-5070: OCSF parsers report a failed parse in `unmapped.parse_error` (the
/// OCSF home for vendor data that has no schema field) and still emit a
/// `class_uid` (0) so the raw record lands in `ocsf_logs`. Root `.parse_error`
/// / `.metadata.parse_error`, runtime failures and output without a
/// `class_uid` reach this lane as the `_ocsf_failure` record (NAN-5346),
/// which always sets `unmapped.parse_error`, so this is the only failure
/// signal on the OCSF lane and each event is counted once. Runs after
/// [`OCSF_PREPARE_VRL`], which nests the OCSF object under `.event`.
pub(super) const OCSF_PARSER_FAILURE_VRL: &str =
    "._nano_parser_failure = !is_nullish(.event.unmapped.parse_error)";

/// NAN-5346: suffix of the per-parser OCSF parse-error record remap.
pub(super) const OCSF_FAILURE_SUFFIX: &str = "_ocsf_failure";

/// NAN-5346: the OCSF parse-error record. Under OCSF a parser runtime failure
/// (an event Vector rerouted to a parser remap's `.dropped` port, annotated
/// with `.metadata.dropped`) and any parser output without a `class_uid` (or
/// with a root `.parse_error` / `.metadata.parse_error`) used to take the UDM
/// `_output` path into `logs`, which OCSF search never reads. This shapes them
/// into a Base Event (class 0) that keeps the raw text in `raw_data` and the
/// error, the failing stage and the parser identity under `unmapped`, like the
/// record a first-party OCSF parser emits for input it cannot parse (NAN-5340).
/// The record then takes `_ocsf_prepare`, where [`OCSF_PARSER_FAILURE_VRL`]
/// counts it as a parse failure. Output the parser did produce is kept whole
/// under `unmapped.parser_output`. Expects `nano_parser_id` and
/// `nano_parser_name` to be set first.
///
/// Credential-named fields are removed from the event FIRST (the same
/// key-level redaction [`OCSF_PREPARE_VRL`] runs), because both `raw_data`
/// (the serialized event when it has no `message`) and `parser_output`
/// snapshot it here, before `_ocsf_prepare` could redact the copy.
pub(super) const OCSF_PARSE_FAILURE_RECORD_VRL: &str = concat!(
    credential_field_redaction_vrl!(),
    // NAN-5839: before `raw_data` / `parser_output` snapshot the event.
    source_timezone_strip_vrl!(),
    r#"nano_error = ""
nano_stage = "parser"
nano_output = null
if exists(.metadata.dropped.message) {
    nano_error = to_string(.metadata.dropped.message) ?? "Parser runtime error"
    nano_stage = to_string(.metadata.dropped.component_id) ?? "parser"
} else {
    nano_output = .
    if exists(.parse_error) {
        nano_error = to_string(.parse_error) ?? "Unknown parse error"
    } else if exists(.metadata.parse_error) {
        nano_error = to_string(.metadata.parse_error) ?? "Unknown parse error"
    }
    if nano_error == "" {
        nano_error = "parser output has no OCSF class_uid"
        nano_stage = "ocsf_mapping"
    }
}
nano_raw = to_string(.message) ?? ""
if nano_raw == "" { nano_raw = encode_json(.) }
nano_time = 0
nano_ts = .timestamp
if is_string(nano_ts) { nano_ts = parse_timestamp(to_string(nano_ts) ?? "", "%+") ?? null }
if is_timestamp(nano_ts) { nano_time = to_unix_timestamp(timestamp!(nano_ts), unit: "milliseconds") }
nano_unmapped = { "parse_error": nano_error, "parse_stage": nano_stage, "parser_id": nano_parser_id, "parser_name": nano_parser_name }
if nano_output != null { nano_unmapped = merge(nano_unmapped, { "parser_output": nano_output }) }
. = {
    "class_uid": 0,
    "category_uid": 0,
    "activity_id": 0,
    "type_uid": 0,
    "severity_id": 0,
    "time": nano_time,
    "message": "Parse failure (" + nano_parser_name + "): " + nano_error,
    "raw_data": nano_raw,
    "metadata": { "product": { "name": nano_parser_name } },
    "unmapped": nano_unmapped
}"#
);

/// NAN-5264: an OCSF record the parser could not really parse, but did not
/// report as a failure either. First-party OCSF parsers handle input they do
/// not recognise by emitting a minimal record that still lands with its raw
/// body, so a source receiving the wrong shape looked 100% healthy.
///
/// The ONLY signal is the explicit marker `unmapped.parse_fallback` (any value
/// but null / `false`), which the first-party fallback branches set
/// (nano-rs/parsers#65). Rejected signals, each of which flags correct parses:
///
/// - `metadata.log_level = "error"`: several parsers carry the source's own
///   severity there.
/// - `class_uid` 0: Base Event is a correct parse for many sources
///   (windows_event_xml's unmapped EventIDs, journald, RouterOS, Sophos and
///   Azure Monitor default branches, nano's own logs).
/// - no event time (`time` missing or <= 0): every year-less RFC3164 syslog
///   line, and well-formed Proofpoint DLP / Qualys / Rapid7 records, parse
///   correctly with `time` 0 (`_ocsf_prepare` falls back to ingest time).
///
/// A record that already counts as a failure is not also a fallback. Runs
/// after [`OCSF_PARSER_FAILURE_VRL`], on the prepared row (OCSF under `.event`).
pub(super) const OCSF_PARSER_FALLBACK_VRL: &str = r#"nano_fallback_marker = .event.unmapped.parse_fallback
nano_marked = !is_nullish(nano_fallback_marker) && nano_fallback_marker != false
._nano_parser_fallback = is_nullish(.event.unmapped.parse_error) && nano_marked"#;

/// NAN-4963: suffix of the per-parser OCSF lane-stamp remap.
pub(super) const OCSF_LANE_STAMP_SUFFIX: &str = "_source_lane";

/// NAN-4963: the OCSF lane stamp. `_ocsf_prepare` recovers the row's
/// `source_type` and the event's `metadata.log_source` from `%source_type`,
/// because an OCSF parser's `. = {OCSF object}` wipes the root. Only some
/// ingress lanes stashed it (HTTP `source_type_extract`, dispatch-bound pull
/// source configs). Splunk HEC (`hec_normalize` / `splunk_hec_route`),
/// Vector-native (`vector_merge`) and OTLP logs (`otlp_logs_prep`) never did,
/// so every OCSF row from those lanes was stored as `unknown`; and the HTTP
/// stash was taken BEFORE a system-level source config's routing rules
/// rewrote `.source_type`. Stamping on the parser's own input records the
/// value the event was actually claimed on (the router / filter matched this
/// parser's `match_values` against `.source_type`), whatever lane it came
/// from. It runs before the parser, so a parser that sets `%source_type` or
/// `metadata.log_source` itself still wins; an unset or `unknown` lane leaves
/// any upstream stash untouched.
pub(super) const OCSF_LANE_STAMP_VRL: &str = r#"# NAN-4963: record the lane this event was claimed on for _ocsf_prepare.
nano_lane = downcase(to_string(.source_type) ?? "")
if nano_lane != "" && nano_lane != "unknown" { %source_type = nano_lane }"#;

/// NAN-5902 review P1-1: the lossless HEC record is consumed by the
/// `_hec_payload` step (or by no one); appended to `_source_tz`, the last step
/// before the parser, so no OCSF parser lane carries it through `_parse`.
pub(super) const HEC_RECORD_DROP_VRL: &str = "# NAN-5902: the lossless HEC record ends before the parser.\ndel(%nano_hec_record)";

/// NAN-5839: the per-source timezone step, `<name>_source_tz`.
pub(super) const SOURCE_TIMEZONE_SUFFIX: &str = "_source_tz";

/// NAN-5839: the `.nano.*` control fields a parser reads (parsers#87). nano
/// owns them: the `<name>_source_tz` step deletes any a sender supplied
/// before setting its own, on every OCSF source and lane.
pub(super) const NANO_CONTROL_FIELDS: &[&str] = &["source_timezone"];

/// NAN-5839: the `unmapped.nano_*` markers only a parser may set (parsers#87:
/// the zone it read an offset-less clock in, and its provenance markers).
/// SIEM Health trusts `nano_time_assumed_tz`, so a sender must never supply
/// one: the step deletes them from the event root, from a root `unmapped`
/// object, and from the HEC sibling stash `_ocsf_prepare` merges into
/// `unmapped` (`%nano_hec_event`).
pub(super) const NANO_PARSER_MARKERS: &[&str] =
    &["nano_time_assumed_tz", "nano_time_source", "nano_operational"];

/// NAN-5839: the `<name>_source_tz` step. Rendered on EVERY OCSF source (the
/// default UTC included), immediately before the parser.
///
/// 1. Deletes every sender-supplied control field ([`NANO_CONTROL_FIELDS`])
///    and an emptied `.nano`, plus the `%nano_source_timezone` twin: an
///    untrusted HTTP / HEC / OTLP / syslog / Vector payload can never choose
///    the zone its own offset-less clock is read in.
/// 2. Deletes every sender-supplied parser marker ([`NANO_PARSER_MARKERS`]).
/// 3. When the source has a non-default, validated timezone
///    ([`nanosiem_core::timezone::source_timezone_for_injection`]), sets
///    `.nano.source_timezone` for the parser (an IANA name or `±HH:MM`; the
///    parser reads and removes it before anything else) and records it in
///    `%nano_source_timezone` so the storage boundary can strip it from a
///    parser that never read it (`source_timezone_strip_vrl!`). A non-object
///    `.nano` (a sender's string, array or number) is replaced first, so it
///    cannot defeat the setting. The value is a validated zone name or
///    offset, JSON-escaped anyway.
///
/// With no setting, a non-object `.nano` is left alone (the parser ignores
/// it and reads the clock as UTC).
pub(super) fn source_timezone_vrl(timezone: Option<&str>) -> String {
    let mut vrl = String::from(
        "# NAN-5839: nano owns the parser control fields; a sender cannot set them.\n\
         if is_object(.nano) {\n",
    );
    for field in NANO_CONTROL_FIELDS {
        vrl.push_str(&format!("    del(.nano.{field})\n"));
    }
    vrl.push_str(
        "    if is_empty(object!(.nano)) { del(.nano) }\n\
         }\n",
    );
    // NAN-5846: the flat dotted spelling of the same stored path. A parser
    // reads only the nested field, but a root-keeping parser would store both
    // spellings, which ClickHouse refuses (Code 117, the whole batch). It is
    // the sender's data, so it is moved, never dropped: stashed in metadata,
    // and the storage boundary keeps it in `unmapped.source_nano_json`
    // (`ingest_provenance_vrl!`).
    vrl.push_str("%nano_reserved_spill = null\n");
    for field in NANO_CONTROL_FIELDS {
        vrl.push_str(&format!(
            "if exists(.\"nano.{field}\") {{\n    nano_flat_control = del(.\"nano.{field}\")\n    %nano_reserved_spill = set!(object(%nano_reserved_spill) ?? {{}}, [\"root:nano.{field}\"], nano_flat_control)\n}}\n"
        ));
    }
    vrl.push_str(
        "%nano_source_timezone = null\n\
         # NAN-5839: only the parser sets its unmapped.nano_* markers.\n",
    );
    for marker in NANO_PARSER_MARKERS {
        vrl.push_str(&format!(
            "del(.{marker})\n\
             if is_object(.unmapped) {{ del(.unmapped.{marker}) }}\n\
             if is_object(%nano_hec_event) {{ del(%nano_hec_event.{marker}) }}\n"
        ));
    }
    vrl.push_str(HEC_RECORD_DROP_VRL);
    vrl.push('\n');
    if let Some(timezone) = timezone {
        let literal = serde_json::to_string(timezone).unwrap_or_else(|_| "\"UTC\"".into());
        vrl.push_str(&format!(
            "# NAN-5839: the log source's timezone, for timestamps without an offset.\n\
             if !is_object(.nano) {{ .nano = {{}} }}\n\
             .nano.source_timezone = {literal}\n\
             %nano_source_timezone = {literal}"
        ));
    }
    vrl.trim_end().to_string()
}

impl VectorConfigManager {
    /// Generate Vector TOML config for a single parser (returns string)
    pub fn generate_parser_config_string(&self, parser: &Parser) -> String {
        self.generate_parser_config(parser)
    }

    /// [`Self::generate_parser_config`] behind the NAN-4919 deploy guard: the
    /// rendered document must contain only what the parser/pipeline compiler
    /// produces (see [`crate::parsers::pipe::guard`]). Every path that WRITES a
    /// parser TOML Vector will load (deploy, stage) goes through this.
    ///
    /// NAN-4953: the returned document is what goes to disk, so it is escaped
    /// against Vector's environment interpolation ([`nanosiem_core::vector_env::escape_file`]):
    /// the live Vector expands `${NAME}` / `$NAME` anywhere in the raw file,
    /// including inside a tenant's VRL string literals, and its environment
    /// holds `CLICKHOUSE_PASSWORD` and `VECTOR_AUTH_TOKEN`. The guard checks
    /// the unescaped document (the compiler's own output).
    pub(super) fn guarded_parser_config(
        &self,
        parser: &Parser,
    ) -> Result<String, super::VectorConfigError> {
        self.guarded_parser_config_in(parser, RouterLayout::Flat)
    }

    /// [`Self::guarded_parser_config`] for a parser in a deploy set (see
    /// [`RouterLayout::of`]).
    pub(super) fn guarded_parser_config_in(
        &self,
        parser: &Parser,
        layout: RouterLayout,
    ) -> Result<String, super::VectorConfigError> {
        let config = self.render_parser_config(parser, Self::ocsf_mode(), layout);
        crate::parsers::pipe::guard::check_document(
            &Self::safe_name(&parser.name),
            &parser.parser_vrl,
            &config,
            &crate::parsers::pipe::native::runtime_transforms(),
        )
        .map_err(|reason| {
            super::VectorConfigError::ValidationFailed(format!(
                "Log source '{}': {reason}",
                parser.name
            ))
        })?;
        Ok(nanosiem_core::vector_env::escape_file(&config))
    }

    /// Generate Vector TOML config for a single parser
    pub(super) fn generate_parser_config(&self, parser: &Parser) -> String {
        self.generate_parser_config_for(parser, Self::ocsf_mode())
    }

    /// [`Self::generate_parser_config`] for an explicit schema profile, so the
    /// OCSF render can be unit-tested without the env-racy `ocsf_mode` gate.
    pub(super) fn generate_parser_config_for(&self, parser: &Parser, ocsf: bool) -> String {
        self.render_parser_config(parser, ocsf, RouterLayout::Flat)
    }

    fn render_parser_config(&self, parser: &Parser, ocsf: bool, layout: RouterLayout) -> String {
        // NAN-942: the parser name lands in a single-line TOML comment.
        // Without escape, an admin-set name containing a literal newline
        // could close the comment and inject TOML structure on the next
        // line (e.g. a fresh [sinks.X] section).
        let mut config = format!(
            "# Auto-generated Vector configuration for parser: {}\n\
             # DO NOT EDIT - changes will be overwritten\n\n",
            safe_for_toml_comment(&parser.name),
        );

        let safe_name = Self::safe_name(&parser.name);
        let parse_name = format!("{}_parse", safe_name);
        let extension_name = format!("{}_extension", safe_name);

        let (mut source_config, source_name) = self.generate_source_config_in(parser, layout);

        // NAN-4963: under OCSF, stamp the lane the event was claimed on into
        // event metadata before the parser runs (see `OCSF_LANE_STAMP_VRL`).
        let source_name = if ocsf {
            let stamp_name = format!("{safe_name}{OCSF_LANE_STAMP_SUFFIX}");
            source_config.push_str(&format!(
                "\n[transforms.{stamp_name}]\n\
                 type = \"remap\"\n\
                 inputs = [\"{source_name}\"]\n\
                 source = '''\n\
                 {OCSF_LANE_STAMP_VRL}\n\
                 '''\n"
            ));
            stamp_name
        } else {
            source_name
        };

        // NAN-5340 / NAN-5891 / NAN-5883 / NAN-5902: what the parser
        // receives over HEC (see `hec_payload`). A declared contract gets the
        // lossless view; no declaration gets exactly the v2.0.35 delivery.
        let delivery =
            super::hec_payload::parser_hec_delivery(parser, &runtime_vrl(&parser.parser_vrl).0);
        let source_name =
            match super::hec_payload::hec_payload_transform(&safe_name, &source_name, delivery, ocsf) {
                Some((payload, name)) => {
                    source_config.push_str(&payload);
                    name
                }
                None => source_name,
            };

        // NAN-5839: under OCSF, every source owns its parser control fields
        // (a sender-supplied `.nano.source_timezone` is deleted) and hands a
        // configured timezone to the parser. After the HEC payload step (which
        // replaces the root for a JSON-input parser) and immediately before
        // `_parse` (or the extension, for a stub), so every lane and parser
        // shape goes through it.
        let source_name = if ocsf {
            let timezone = nanosiem_core::timezone::source_timezone_for_injection(&parser.timezone);
            let tz_name = format!("{safe_name}{SOURCE_TIMEZONE_SUFFIX}");
            source_config.push_str(&format!(
                "\n[transforms.{tz_name}]\n\
                 type = \"remap\"\n\
                 inputs = [\"{source_name}\"]\n\
                 source = '''\n\
                 {}\n\
                 '''\n",
                source_timezone_vrl(timezone.as_deref())
            ));
            tz_name
        } else {
            source_name
        };

        // NAN-4919: a processing plan with native steps renders as a chain of
        // generated transforms in the parser slot (after the source router,
        // before the extension and the OCSF / UDM output). `_parse` becomes an
        // identity remap the chain reads from. Stateless plans compile to one
        // ordinary `_parse` remap (see `generate_transform_config`).
        let pipe_chain = crate::parsers::pipe::stored_plan(&parser.parser_vrl)
            .ok()
            .flatten()
            .filter(|plan| plan.has_native())
            .and_then(|plan| {
                crate::parsers::pipe::native::render(&plan, &safe_name, &parse_name).ok()
            });

        let has_extension = parser.extension_enabled
            && parser
                .extension_vrl
                .as_ref()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
        // Stub case: no OOTB parser but extension carries the logic.
        // Skip the _parse transform entirely so the extension reads from source.
        let parser_is_stub = parser.parser_vrl.trim().is_empty();
        let skip_parse_transform = has_extension && parser_is_stub;

        let transform_config = if let Some(chain) = &pipe_chain {
            let mut alias = parser.clone();
            alias.parser_vrl = ".".into();
            let mut text = self.generate_transform_config(&alias, &source_name);
            let mut document = toml::Table::new();
            document.insert("transforms".into(), chain.transforms.clone().into());
            text.push('\n');
            text.push_str(&toml::to_string(&document).unwrap_or_default());
            text
        } else if skip_parse_transform {
            String::new()
        } else {
            self.generate_transform_config(parser, &source_name)
        };

        // `_output` reads successful events from `_extension` when enabled,
        // otherwise from `_parse` (or directly from source in the stub case).
        // Runtime failures take a second path: every parser-authored remap
        // reroutes its original event to `.dropped`, and `_output` unions those
        // events back in after annotating them as parse failures. This makes
        // production parse coverage measurable instead of silently forwarding
        // an unmodified event as a "success" (Vector's default `drop_on_error =
        // false` behavior).
        let pipeline_output = pipe_chain
            .as_ref()
            .map_or_else(|| parse_name.clone(), |chain| chain.output.clone());
        let successful_output_input = if has_extension {
            extension_name.clone()
        } else if skip_parse_transform {
            source_name.clone()
        } else {
            pipeline_output.clone()
        };
        let mut failure_inputs = Vec::new();
        if !skip_parse_transform {
            failure_inputs.push(format!("{parse_name}.dropped"));
            // Every generated remap's error port joins the parse-failure path.
            if let Some(chain) = &pipe_chain {
                failure_inputs.extend(chain.failures.clone());
            }
        }
        if has_extension {
            failure_inputs.push(format!("{extension_name}.dropped"));
        }

        let extension_config = if has_extension {
            let extension_input = if skip_parse_transform {
                source_name.clone()
            } else {
                pipeline_output.clone()
            };
            self.generate_extension_transform(parser, &extension_input)
        } else {
            String::new()
        };

        // NAN-1246: under the OCSF profile, fork OCSF events (the VRL emitted a
        // root `.class_uid`) off to `ocsf_logs`. Generated per parser and gated
        // on NANO_SCHEMA_PROFILE=ocsf so UDM deployments stay byte-identical.
        // The shared `clickhouse_ocsf_logs` sink is emitted once by the deploy
        // orchestration (inputs = every parser's `_ocsf_prepare`).
        //
        // NAN-5346: under OCSF nothing takes the UDM `_output` → `logs` path any
        // more (no `_output`, no `_sample`). Runtime failures and output without
        // a `class_uid` become a class-0 parse-error record (`_ocsf_failure`)
        // on the same `_ocsf_prepare` → `ocsf_logs` path, so they are
        // searchable and parser health counts them through
        // `unmapped.parse_error` (NAN-5070).
        if ocsf {
            let lane = self.generate_ocsf_lane(
                parser,
                &safe_name,
                &successful_output_input,
                &failure_inputs,
            );
            for block in [&source_config, &transform_config, &extension_config, &lane] {
                if !block.is_empty() {
                    config.push_str(block);
                    config.push_str("\n");
                }
            }
            return config;
        }

        let mut output_inputs = vec![successful_output_input];
        output_inputs.extend(failure_inputs);
        let output_config = self.generate_output_transform(parser, &output_inputs);

        config.push_str(&source_config);
        config.push_str("\n");
        if !transform_config.is_empty() {
            config.push_str(&transform_config);
            config.push_str("\n");
        }
        if !extension_config.is_empty() {
            config.push_str(&extension_config);
            config.push_str("\n");
        }
        config.push_str(&output_config);

        if let Some(sample_config) = self.generate_sample_transform(parser) {
            config.push_str("\n");
            config.push_str(&sample_config);
        }

        config
    }

    /// NAN-1246: true only under `NANO_SCHEMA_PROFILE=ocsf` — the deployment-wide
    /// gate for generating the native-OCSF ingestion lane (unset also means OCSF,
    /// NAN-5271). UDM → false, so no OCSF transforms/sink are emitted.
    pub(crate) fn ocsf_mode() -> bool {
        nanosiem_core::schema::active_profile_from_env()
            .map(|p| p.id() == nanosiem_core::schema::SchemaId::Ocsf)
            .unwrap_or(false)
    }

    /// NAN-1246: per-parser OCSF fork. Routes events whose VRL emitted a root
    /// `.class_uid` into `{name}_ocsf_prepare` (which shapes the `ocsf_logs` row:
    /// `{event, timestamp, source_type}`) → the shared `clickhouse_ocsf_logs` sink.
    /// `source_type` is recovered from the event metadata stashed upstream (the
    /// parser's `. = {OCSF object}` wipes the root).
    ///
    /// NAN-5346: everything else (`{name}_ocsf_split._unmatched`, plus every
    /// parser-authored remap's `.dropped` port in `failure_inputs`) goes to
    /// `{name}_ocsf_failure`, which shapes a class-0 parse-error record
    /// ([`OCSF_PARSE_FAILURE_RECORD_VRL`]) and feeds the same `_ocsf_prepare`.
    fn generate_ocsf_lane(
        &self,
        parser: &Parser,
        safe_name: &str,
        input_name: &str,
        failure_inputs: &[String],
    ) -> String {
        let split = format!("{}_ocsf_split", safe_name);
        let prepare = format!("{}_ocsf_prepare", safe_name);
        let failure = format!("{}{OCSF_FAILURE_SUFFIX}", safe_name);
        let failure_input_list = std::iter::once(format!("{split}._unmatched"))
            .chain(failure_inputs.iter().cloned())
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "[transforms.{split}]\n\
             type = \"route\"\n\
             inputs = [\"{input_name}\"]\n\
             [transforms.{split}.route]\n\
             # Explicit parser failures take the parse-error record path so the\n\
             # raw event and the error stay searchable and countable.\n\
             ocsf = 'exists(.class_uid) && !exists(.parse_error) && !exists(.metadata.parse_error)'\n\
             \n\
             # NAN-5346: runtime failures and output without a class_uid.\n\
             [transforms.{failure}]\n\
             type = \"remap\"\n\
             inputs = [{failure_input_list}]\n\
             source = '''\n\
             nano_parser_id = \"{parser_id}\"\n\
             nano_parser_name = \"{parser_name}\"\n\
             {failure_record}\n\
             '''\n\
             \n\
             [transforms.{prepare}]\n\
             type = \"remap\"\n\
             inputs = [\"{split}.ocsf\", \"{failure}\"]\n\
             source = '''\n\
             {vrl}\n\
             # Protected identity for the pre-sampling parser-health branch.\n\
             # The OCSF ClickHouse sink ignores this internal field.\n\
             ._nano_parser_id = \"{parser_id}\"\n\
             {failure_flag}\n\
             {fallback}\n\
             '''\n",
            parser_id = parser.id,
            parser_name = escape_vrl_string(&parser.name),
            failure_record = OCSF_PARSE_FAILURE_RECORD_VRL,
            vrl = OCSF_PREPARE_VRL,
            failure_flag = OCSF_PARSER_FAILURE_VRL,
            fallback = OCSF_PARSER_FALLBACK_VRL
        )
    }

    /// Generate the optional `{safe_name}_extension` remap transform (NAN-874).
    ///
    /// Runs after the parser's `_parse` step (or directly from source in the
    /// stub case) and feeds its output into `_output`. Stays a no-op when
    /// `extension_vrl` is None / blank — the caller decides whether to emit.
    pub(super) fn generate_extension_transform(&self, parser: &Parser, input_name: &str) -> String {
        let safe_name = Self::safe_name(&parser.name);
        let extension_name = format!("{}_extension", safe_name);

        let (vrl, plan) = runtime_vrl(parser.extension_vrl.as_deref().unwrap_or(""));
        if plan {
            let source = toml_basic_string(&vrl);
            return format!("[transforms.{extension_name}]\ntype = \"remap\"\ninputs = [\"{input_name}\"]\ndrop_on_abort = true\ndrop_on_error = true\nreroute_dropped = true\nsource = {source}\n");
        }

        // SECURITY: same TOML-injection sanitization as parser_vrl.
        let sanitized_vrl = parser
            .extension_vrl
            .as_deref()
            .unwrap_or("")
            .replace("'''", "' ' '")
            .replace("\r\n", "\n")
            .replace("\r", "\n");

        format!(
            "[transforms.{}]\n\
             type = \"remap\"\n\
             inputs = [\"{}\"]\n\
             drop_on_abort = true\n\
             drop_on_error = true\n\
             reroute_dropped = true\n\
             # Parser extension (NAN-874) — chained after parse, before output\n\
             source = '''\n\
             {}\n\
             '''\n",
            extension_name, input_name, sanitized_vrl
        )
    }

    /// Generate a sample transform for parsers with sampling enabled.
    /// Returns None if sampling is not configured or ratio is out of range.
    pub(super) fn generate_sample_transform(&self, parser: &Parser) -> Option<String> {
        let ratio = parser.sampling_ratio?;
        if ratio <= 0.0 || ratio >= 1.0 {
            return None;
        }

        let safe_name = Self::safe_name(&parser.name);
        let output_name = format!("{}_output", safe_name);
        let sample_name = format!("{}_sample", safe_name);

        let user_exclude = parser
            .sampling_exclude_condition
            .as_deref()
            .unwrap_or("")
            .trim();
        let durable_bypass = "(to_bool(._nano_durable_ingest) ?? false)";
        // NAN-5012: the tenant condition is embedded only in its checked,
        // self-contained form (`vrl_safety::render_condition`). The deploy
        // render runs `vrl_safety::quarantine` first, which turns sampling
        // off for a condition that fails the allowlist / read-only check, and
        // the deploy guard re-compiles the whole `exclude`.
        let exclude_condition = if user_exclude.is_empty() {
            format!("{durable_bypass} || (to_bool(._nano_parser_failure) ?? false)")
        } else {
            format!(
                "{durable_bypass} || (to_bool(._nano_parser_failure) ?? false) || {}",
                crate::parsers::vrl_safety::render_condition(user_exclude)
            )
        };
        // NAN-4953 audit: a full TOML basic-string escape. Escaping `"` alone
        // let a tenant `\\` or newline in the condition break the string.
        let exclude_block = format!("exclude = {}\n", toml_basic_string(&exclude_condition));

        Some(format!(
            "[transforms.{sample_name}]\n\
             type = \"sample\"\n\
             inputs = [\"{output_name}\"]\n\
             ratio = {ratio}\n\
             {exclude_block}\n"
        ))
    }

    /// Generate transform configuration with the parser's VRL code
    pub(super) fn generate_transform_config(&self, parser: &Parser, source_name: &str) -> String {
        let safe_name = Self::safe_name(&parser.name);
        let transform_name = format!("{}_parse", safe_name);

        let (runtime, plan) = runtime_vrl(&parser.parser_vrl);
        if plan {
            // NAN-4919: compiled plan VRL embeds tenant literals (set values,
            // mask replacements); a TOML basic string preserves every byte,
            // including triple quotes, instead of rewriting tenant data.
            let source = toml_basic_string(&runtime);
            return format!("[transforms.{transform_name}]\ntype = \"remap\"\ninputs = [\"{source_name}\"]\ndrop_on_abort = true\ndrop_on_error = true\nreroute_dropped = true\nsource = {source}\n");
        }

        // SECURITY: Sanitize VRL code to prevent TOML injection
        // The validator should have already blocked ''', but double-check here
        let sanitized_vrl = parser
            .parser_vrl
            .replace("'''", "' ' '") // Break up triple quotes
            .replace("\r\n", "\n") // Normalize line endings
            .replace("\r", "\n");

        format!(
            "[transforms.{}]\n\
             type = \"remap\"\n\
             inputs = [\"{}\"]\n\
             drop_on_abort = true\n\
             drop_on_error = true\n\
             reroute_dropped = true\n\
             source = '''\n\
             {}\n\
             '''\n",
            transform_name, source_name, sanitized_vrl
        )
    }

    /// Generate output transform that flattens to the expected format
    ///
    /// `input_names` includes the successful upstream transform plus every
    /// parser-authored remap's `.dropped` output. Runtime failures therefore
    /// converge on the same durable UDM row shape as successful events.
    ///
    /// NOTE: This template avoids using `??` (error coalescing) operators inline
    /// because Vector's strict mode (E651) rejects them when the left-hand side
    /// is guaranteed to exist. Instead, we use explicit null checks with if/else.
    ///
    /// IMPORTANT: This transform preserves .ext fields from the parser. The .ext object
    /// is passed through to the ClickHouse mapping where it becomes a native JSON column.
    /// Parsers should set source-specific queryable fields on .ext (e.g., .ext.risk_level).
    /// This transform also injects vendor, product, and category from log_sources metadata
    /// so they flow through to ClickHouse columns without requiring parsers to set them.
    pub(super) fn generate_output_transform(
        &self,
        parser: &Parser,
        input_names: &[String],
    ) -> String {
        let safe_name = Self::safe_name(&parser.name);
        let output_name = format!("{}_output", safe_name);
        let input_list = input_names
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");

        // For routed parsers, use the parser name as source_type (e.g., "apache")
        // For other source types, use the source_type field
        let output_source_type = if parser.source_type == "routed" {
            safe_name.clone()
        } else {
            parser.source_type.clone()
        };

        // Generate timezone VRL if non-UTC
        let timezone_vrl = nanosiem_core::timezone::generate_timezone_vrl(&parser.timezone);

        // Get vendor, product, category, namespace from log_sources config
        let vendor = parser.vendor.clone().unwrap_or_default();
        let product = parser.product.clone().unwrap_or_default();
        let category = parser.category.clone().unwrap_or_default();
        let namespace = &parser.namespace;

        // Build vendor_product for backwards compatibility
        let vendor_product = match (&parser.vendor, &parser.product) {
            (Some(v), Some(p)) if !v.is_empty() && !p.is_empty() => format!("{} {}", v, p),
            (Some(v), None) if !v.is_empty() => v.clone(),
            (None, Some(p)) if !p.is_empty() => p.clone(),
            _ => String::new(),
        };

        format!(
            "[transforms.{}]\n\
             type = \"remap\"\n\
             inputs = [{}]\n\
             source = '''\n\
             # Flatten for ClickHouse - standard NanoSIEM format\n\
             # Spread all .udm fields to top level, preserve .ext\n\
             # The clickhouse_mapping transform handles final column assignment and ext capture\n\
             \n\
             # Handle timestamp - use udm.timestamp if set, otherwise now()\n\
             ts_val = .udm.timestamp\n\
             if ts_val == null {{\n\
                 ts_val = now()\n\
             }}\n\
             \n\
             {}\
             # Handle metadata - ensure it's an object\n\
             meta_val = .metadata\n\
             if !is_object(meta_val) {{\n\
                 meta_val = {{}}\n\
             }}\n\
             # Vector annotates rerouted runtime failures under\n\
             # `.metadata.dropped`. Preserve the full diagnostic and promote\n\
             # stable fields that ClickHouse health queries can aggregate.\n\
             if exists(.metadata.dropped.message) {{\n\
                 meta_val.parse_failure = true\n\
                 meta_val.parse_error = to_string(.metadata.dropped.message) ?? \"Parser runtime error\"\n\
                 meta_val.parse_stage = to_string(.metadata.dropped.component_id) ?? \"parser\"\n\
             }} else if exists(.parse_error) {{\n\
                 meta_val.parse_failure = true\n\
                 meta_val.parse_error = to_string(.parse_error) ?? \"Unknown parse error\"\n\
             }} else if exists(.metadata.parse_error) {{\n\
                 meta_val.parse_failure = true\n\
             }}\n\
             # Protected deployment identity: parser-authored VRL cannot spoof\n\
             # attribution because this is assigned after the parser runs.\n\
             meta_val.parser_id = \"{}\"\n\
             meta_val.parser_name = \"{}\"\n\
             parse_failure_val = to_bool(meta_val.parse_failure) ?? false\n\
             # HTTP/OTLP success covers every record, so configured sampling\n\
             # must bypass these protocol lanes (NAN-5004). Keep the marker\n\
             # only until clickhouse_mapping; it is never persisted.\n\
             durable_ingest_val = to_bool(%nano_durable_ingest) ?? false\n\
             \n\
             # Handle ext - preserve source-specific queryable fields\n\
             # Parser sets fields like .ext.principal_id, .ext.bucket_name\n\
             ext_val = .ext\n\
             if ext_val == null {{\n\
                 ext_val = {{}}\n\
             }}\n\
             \n\
             # NAN-5340: an HEC object event's sibling keys (metadata stash\n\
             # from hec_normalize) for a text parser that read only its\n\
             # `message`. They land under `ext`, never replacing a key the\n\
             # parser set in `ext` or `udm`.\n\
             nano_hec_event = %nano_hec_event\n\
             if is_object(nano_hec_event) && is_object(ext_val) {{\n\
                 nano_ext = object!(ext_val)\n\
                 nano_udm = object(.udm) ?? {{}}\n\
                 for_each(object!(nano_hec_event)) -> |nano_key, nano_value| {{\n\
                     if !includes([\"message\", \"parse_error\", \"parse_fallback\", \"parse_failure\", \"claimed_source_type\", \"client_ip\", \"ingest_client_ip\", \"ingest_peer\"], nano_key) && (get(nano_ext, [nano_key]) ?? null) == null && (get(nano_udm, [nano_key]) ?? null) == null {{\n\
                         nano_ext = set!(nano_ext, [nano_key], nano_value)\n\
                     }}\n\
                 }}\n\
                 ext_val = nano_ext\n\
             }}\n\
             # NAN-5891: the HEC metadata ends here (not carried into the disk buffer).\n\
             del(%nano_hec_record)\n\
             del(%nano_hec_event)\n\
             del(%nano_hec)\n\
             \n\
             # Handle source_type - use .source_type if set, otherwise default\n\
             st_val = .source_type\n\
             if st_val == null {{\n\
                 st_val = \"{}\"\n\
             }}\n\
             \n\
             # NAN-4912: the type a token-bound sender declared, when it\n\
             # differs from the token's source. Read from event METADATA,\n\
             # which the ingest lanes set and a root-replacing parser keeps.\n\
             claimed_val = %nano_claimed_source_type\n\
             \n\
             # Preserve message and udm object\n\
             msg_val = .message\n\
             udm_val = .udm\n\
             if udm_val == null {{\n\
                 udm_val = {{}}\n\
             }}\n\
             \n\
             # Start with base fields\n\
             . = {{\n\
                 \"timestamp\": ts_val,\n\
                 \"message\": msg_val,\n\
                 \"metadata\": encode_json(meta_val),\n\
                 \"_nano_parser_failure\": parse_failure_val,\n\
                 \"_nano_durable_ingest\": durable_ingest_val,\n\
                 \"ext\": ext_val,\n\
                 \"source_type\": st_val,\n\
                 \"claimed_source_type\": claimed_val\n\
             }}\n\
             \n\
             # Inject vendor, product, and category from log_sources metadata\n\
             # These are configured in the UI and don't require parser VRL to set them\n\
             .vendor = \"{}\"\n\
             .product = \"{}\"\n\
             .vendor_product = \"{}\"\n\
             .category = \"{}\"\n\
             .namespace = \"{}\"\n\
             \n\
             # Spread ALL .udm fields to top level for clickhouse_mapping\n\
             # This includes src_ip, action, user, category, user_type, etc.\n\
             # Note: category from udm will override the default if parser sets it\n\
             udm_keys, err = keys(udm_val)\n\
             if err == null {{\n\
                 for_each(udm_keys) -> |_idx, key| {{\n\
                     if key != \"timestamp\" && key != \"message\" {{\n\
                         val, get_err = get(udm_val, [key])\n\
                         if get_err == null && val != null {{\n\
                             . = set!(., [key], val)\n\
                         }}\n\
                     }}\n\
                 }}\n\
             }}\n\
             '''\n",
            output_name,
            input_list,
            timezone_vrl
                .as_deref()
                .map(|vrl| format!("{}\n             \n             ", vrl))
                .unwrap_or_default(),
            parser.id,
            escape_vrl_string(&parser.name),
            // NAN-5033: `source_type` reaches this literal from any writer
            // (repository import stored it unvalidated), so it is escaped
            // like every other scalar here.
            escape_vrl_string(&output_source_type),
            // NAN-942: metadata fields are admin-controlled string scalars
            // that flow into VRL double-quoted literals (`.vendor = "{}"`).
            // Without escape, a value containing `"`, `\`, or `\n` would
            // close the string and let following text be parsed as VRL.
            // `vector validate` would catch malformed VRL, but valid
            // injected VRL would pass.
            escape_vrl_string(&vendor),
            escape_vrl_string(&product),
            escape_vrl_string(&vendor_product),
            escape_vrl_string(&category),
            escape_vrl_string(namespace),
        )
    }
}

#[cfg(test)]
#[path = "parser_config_pipe_tests.rs"]
mod pipe_tests;

#[cfg(test)]
mod tests {
    use super::super::VectorConfigManager;
    use crate::parsers::types::Parser;
    use chrono::Utc;
    use uuid::Uuid;

    fn make_parser(
        parser_vrl: &str,
        extension_vrl: Option<&str>,
        extension_enabled: bool,
    ) -> Parser {
        Parser {
            activation_parked: false,
            id: Uuid::new_v4(),
            name: "test_apache".to_string(),
            description: None,
            source_type: "routed".to_string(),
            parser_vrl: parser_vrl.to_string(),
            output_fields: None,
            feed_id: None,
            dispatch_source_config_id: None,
            dispatch_route_name: None,
            namespace: "default".to_string(),
            enabled: true,
            validated: true,
            validation_error: None,
            timezone: "UTC".to_string(),
            match_values: None,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            extension_vrl: extension_vrl.map(|s| s.to_string()),
            extension_enabled,
            category: None,
            vendor: None,
            product: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn manager() -> VectorConfigManager {
        VectorConfigManager::new(std::path::PathBuf::from("/tmp/nanosiem-test"))
    }

    /// Without an enabled extension, output reads directly from _parse — same as before NAN-874.
    #[test]
    fn extension_disabled_keeps_parse_to_output_chain() {
        // NAN-5271: an unset profile now means OCSF; this asserts the UDM shape.
        let _udm = nanosiem_core::schema::pin_active_schema_for_test(nanosiem_core::schema::SchemaId::Udm);
        let m = manager();
        let p = make_parser(".message = string!(.message)", None, false);
        let config = m.generate_parser_config_string(&p);

        assert!(config.contains("[transforms.test_apache_parse]"));
        assert!(config.contains("[transforms.test_apache_output]"));
        assert!(
            !config.contains("[transforms.test_apache_extension]"),
            "extension block must not appear when disabled"
        );
        // `_output` reads successes plus the parser's recovered runtime errors.
        assert!(
            config.contains("inputs = [\"test_apache_parse\", \"test_apache_parse.dropped\"]"),
            "output should consume _parse and its dropped output: {config}"
        );
        let parse_block = config
            .split("[transforms.test_apache_parse]")
            .nth(1)
            .expect("parse block")
            .split("[transforms.")
            .next()
            .unwrap();
        assert!(
            parse_block.contains("drop_on_abort = true"),
            "{parse_block}"
        );
        assert!(
            parse_block.contains("drop_on_error = true"),
            "{parse_block}"
        );
        assert!(
            parse_block.contains("reroute_dropped = true"),
            "{parse_block}"
        );
        assert!(
            config.contains(&format!("meta_val.parser_id = \"{}\"", p.id)),
            "output must carry protected parser attribution: {config}"
        );
    }

    /// An empty/blank extension_vrl should be treated as no extension even when extension_enabled=true.
    #[test]
    fn extension_enabled_but_blank_is_ignored() {
        let m = manager();
        let p = make_parser(".message = string!(.message)", Some("   "), true);
        let config = m.generate_parser_config_string(&p);

        assert!(
            !config.contains("[transforms.test_apache_extension]"),
            "blank extension should not emit a transform block: {config}"
        );
    }

    /// Enabled extension: chain becomes _parse → _extension → _output.
    #[test]
    fn enabled_extension_chains_between_parse_and_output() {
        // NAN-5271: an unset profile now means OCSF; this asserts the UDM shape.
        let _udm = nanosiem_core::schema::pin_active_schema_for_test(nanosiem_core::schema::SchemaId::Udm);
        let m = manager();
        let p = make_parser(
            ".message = string!(.message)",
            Some(".team = \"soc\""),
            true,
        );
        let config = m.generate_parser_config_string(&p);

        assert!(config.contains("[transforms.test_apache_parse]"));
        assert!(config.contains("[transforms.test_apache_extension]"));
        assert!(config.contains("[transforms.test_apache_output]"));

        // Extension reads from _parse, output reads from _extension.
        let ext_block = config
            .split("[transforms.test_apache_extension]")
            .nth(1)
            .expect("extension block")
            .split("[transforms.")
            .next()
            .unwrap();
        assert!(
            ext_block.contains("inputs = [\"test_apache_parse\"]"),
            "extension should consume _parse: {ext_block}"
        );

        let out_block = config
            .split("[transforms.test_apache_output]")
            .nth(1)
            .expect("output block")
            .split("[transforms.")
            .next()
            .unwrap();
        assert!(
            out_block.contains(
                "inputs = [\"test_apache_extension\", \"test_apache_parse.dropped\", \
                 \"test_apache_extension.dropped\"]"
            ),
            "output should consume extension success and both failure paths: {out_block}"
        );
        assert!(ext_block.contains("drop_on_error = true"), "{ext_block}");
        assert!(ext_block.contains("reroute_dropped = true"), "{ext_block}");

        // Extension body is present.
        assert!(
            ext_block.contains(".team = \"soc\""),
            "extension VRL body should appear: {ext_block}"
        );
    }

    /// Stub case: parser_vrl is empty and only the extension carries the logic.
    /// No _parse transform; extension reads from the source directly.
    #[test]
    fn stub_case_skips_parse_and_extension_reads_from_source() {
        // NAN-5271: an unset profile now means OCSF; this asserts the UDM shape.
        let _udm = nanosiem_core::schema::pin_active_schema_for_test(nanosiem_core::schema::SchemaId::Udm);
        let m = manager();
        let p = make_parser("", Some(".message = string!(.raw)"), true);
        let config = m.generate_parser_config_string(&p);

        assert!(
            !config.contains("[transforms.test_apache_parse]"),
            "stub case should not emit _parse: {config}"
        );
        assert!(config.contains("[transforms.test_apache_extension]"));
        assert!(config.contains("[transforms.test_apache_output]"));
        assert!(
            config.contains(
                "inputs = [\"test_apache_extension\", \"test_apache_extension.dropped\"]"
            ),
            "stub extension failures must be recovered without a nonexistent parse input: {config}"
        );
    }

    #[test]
    fn sampling_never_discards_durable_protocols_or_parse_failures() {
        let _udm = nanosiem_core::schema::pin_active_schema_for_test(nanosiem_core::schema::SchemaId::Udm);
        let m = manager();
        let mut p = make_parser(".message = string!(.message)", None, false);
        p.sampling_ratio = Some(0.1);
        p.sampling_exclude_condition = Some(".severity == \"critical\"".to_string());
        let config = m.generate_parser_config_string(&p);

        let sample_block = config
            .split("[transforms.test_apache_sample]")
            .nth(1)
            .expect("sample block");
        assert!(
            sample_block.contains(
                "exclude = \"(to_bool(._nano_durable_ingest) ?? false) || \
                 (to_bool(._nano_parser_failure) ?? false) || \
                 ((.severity == \\\"critical\\\") == true)\""
            ),
            "durable HTTP/OTLP events and parse failures must bypass sampling while preserving the user's exclusion: \
             {sample_block}"
        );
        assert!(
            config.contains("durable_ingest_val = to_bool(%nano_durable_ingest) ?? false"),
            "output must derive the durable-protocol sampling marker: {config}"
        );
        assert!(
            config.contains("\"_nano_durable_ingest\": durable_ingest_val"),
            "output must carry a transient durable-protocol marker: {config}"
        );
        assert!(
            config.contains("\"_nano_parser_failure\": parse_failure_val"),
            "output must carry a transient sampling marker: {config}"
        );
        assert!(
            vrl::compiler::compile(
                r#"(to_bool(._nano_durable_ingest) ?? false) || (to_bool(._nano_parser_failure) ?? false) || ((.severity == "critical") == true)"#,
                &vrl::stdlib::all(),
            )
            .is_ok(),
            "generated sample exclusion must compile as VRL"
        );
    }

    /// TOML-injection guard: triple quotes in extension_vrl must be sanitized.
    #[test]
    fn extension_sanitizes_triple_quote_injection() {
        let m = manager();
        let nasty = "x = \"hi\"\n'''\n[transforms.evil]\ntype = \"remap\"\n'''";
        let p = make_parser(".x = 1", Some(nasty), true);
        let config = m.generate_parser_config_string(&p);

        // Sanitized form replaces ''' with ' ' '.
        assert!(
            !config.contains("\n'''\n[transforms.evil]"),
            "raw triple-quoted injection survived sanitization: {config}"
        );
    }

    /// NAN-942: a parser name containing a literal newline followed by a
    /// fake TOML section must not escape the comment block. The generated
    /// config must NOT contain `[sinks.evil]` (or similar) as an actual
    /// TOML section header — i.e. at the start of a line. Appearing inside
    /// a `#` comment is fine; the TOML parser ignores comments.
    #[test]
    fn parser_name_newline_does_not_escape_toml_comment() {
        let m = manager();
        let mut p = make_parser(".x = 1", None, false);
        p.name = "apache\n[sinks.evil]\ntype = \"console\"\nencoding.codec = \"json\"".to_string();
        let config = m.generate_parser_config_string(&p);

        // Look line-by-line for an actual section header — a non-comment
        // line starting with `[sinks.`.
        for line in config.lines() {
            let trimmed = line.trim_start();
            assert!(
                !(trimmed.starts_with("[sinks.") || trimmed.starts_with("[sources.evil")),
                "parser.name newline produced an actual TOML section header: {line:?}\nfull config:\n{config}"
            );
        }
        // Sanitized form should keep `\n` visible as the escaped sequence
        // `\\n` (backslash-n) inside the comment line.
        assert!(
            config.contains("apache\\n[sinks.evil]\\n"),
            "expected the newline rendered as `\\n` in the comment, got: {config}"
        );
        // Parser the resulting TOML and confirm there's no `[sinks.evil]`
        // section recognised by a real TOML parser.
        // (Use the toml crate, which is already a transitive dep.)
        if let Ok(parsed) = toml::from_str::<toml::Value>(&config) {
            if let Some(t) = parsed.as_table() {
                assert!(
                    !t.contains_key("sinks"),
                    "TOML parser sees a `sinks` section — newline injection escaped"
                );
            }
        }
        // If toml fails to parse the whole generated config (it contains
        // VRL with TOML triple-quoted strings which `toml` should handle),
        // the line-check above is the primary defense.
    }

    /// NAN-942: parser name with embedded CR / DEL / NUL must not break
    /// the TOML comment. Verify they're rendered as escape sequences.
    #[test]
    fn parser_name_control_chars_escaped_in_toml_comment() {
        let m = manager();
        let mut p = make_parser(".x = 1", None, false);
        // \r alone (old-Mac line ending) could also close a comment on
        // some parsers; \x00 / \x7f are non-printables that have no
        // legitimate place in a name.
        p.name = "weird\rname\x00with\x7fcontrols".to_string();
        let config = m.generate_parser_config_string(&p);

        assert!(
            !config.contains('\r'),
            "raw CR in parser.name leaked to config: {config:?}"
        );
        assert!(
            !config.contains('\x00'),
            "raw NUL in parser.name leaked to config"
        );
        assert!(
            config.contains("\\r") && config.contains("\\u0000") && config.contains("\\u007f"),
            "expected escaped controls in the comment, got: {config}"
        );
    }

    /// NAN-942: metadata fields (vendor / product / category / namespace)
    /// flow into VRL double-quoted string literals. A value containing
    /// `"` must be backslash-escaped, not passed through raw — otherwise
    /// the VRL emitter would close the string and let following text be
    /// parsed as VRL.
    ///
    /// We assert the *escaped* form is present (rather than the absence of
    /// raw substrings — the raw substrings still appear, but inside an
    /// escaped string, which is benign).
    #[test]
    fn parser_metadata_vrl_injection_blocked() {
        // The vendor/product/sample literals live in the UDM `_output` / `_sample`.
        let _udm = nanosiem_core::schema::pin_active_schema_for_test(nanosiem_core::schema::SchemaId::Udm);
        let m = manager();
        let mut p = make_parser(".x = 1", None, false);
        p.vendor = Some("evil\"; .pwned = true; //".to_string());
        p.product = Some("\"product\"".to_string());
        p.category = Some("a\nb".to_string());
        p.namespace = "ns\\with\\backslash".to_string();
        let config = m.generate_parser_config_string(&p);

        // Each `"` inside the value must appear as `\"` in the emitted VRL.
        // vendor: `evil"; .pwned = true; //` → `evil\"; .pwned = true; //`
        assert!(
            config.contains(".vendor = \"evil\\\"; .pwned = true; //\""),
            "vendor `\"` must be backslash-escaped in VRL: {config}"
        );
        // product is `"product"` (literal quotes) → `\"product\"`
        assert!(
            config.contains(".product = \"\\\"product\\\"\""),
            "product `\"` must be backslash-escaped in VRL: {config}"
        );
        // category newline must be `\n`, not a real newline that would
        // close the VRL string literal.
        assert!(
            config.contains(".category = \"a\\nb\""),
            "category newline must be escaped in VRL: {config}"
        );
        // namespace backslash must be doubled.
        assert!(
            config.contains(".namespace = \"ns\\\\with\\\\backslash\""),
            "namespace backslash must be doubled in VRL: {config}"
        );

        // Belt-and-suspenders: compile the generated output transform's
        // VRL block. If injection slipped through, the block would either
        // fail to compile (good catch) or — worse — compile to `.pwned
        // = true` as an actual VRL statement.
        use vrl::compiler::compile;
        let blocks: Vec<&str> = {
            let opener = "source = '''";
            let mut out = Vec::new();
            let mut rest = config.as_str();
            while let Some(start) = rest.find(opener) {
                let body = &rest[start + opener.len()..];
                if let Some(end) = body.find("'''") {
                    out.push(&body[..end]);
                    rest = &body[end + 3..];
                } else {
                    break;
                }
            }
            out
        };
        assert!(
            !blocks.is_empty(),
            "expected ≥1 VRL block in generated parser config"
        );
        let fns = vrl::stdlib::all();
        for (idx, block) in blocks.iter().enumerate() {
            assert!(
                compile(block, &fns).is_ok(),
                "VRL block #{idx} failed to compile (metadata-escape regression?): {block}"
            );
        }
    }

    // NAN-1246: the generated OCSF-fork VRL must compile under Vector's stdlib —
    // a syntax slip in the const would only surface at Vector runtime (NAN-667).
    #[test]
    fn ocsf_prepare_vrl_compiles() {
        use vrl::compiler::compile;
        assert!(
            compile(super::OCSF_PREPARE_VRL, &vrl::stdlib::all()).is_ok(),
            "OCSF_PREPARE_VRL failed to compile:\n{}",
            super::OCSF_PREPARE_VRL
        );
    }

    // NAN-1246: the per-parser OCSF lane forks `class_uid` events to `_ocsf_prepare`
    // and its embedded VRL compiles. NAN-5346: everything else (the unmatched
    // port and each `.dropped` port) goes to `_ocsf_failure`, which feeds the
    // same `_ocsf_prepare`. (Tests `generate_ocsf_lane` directly to avoid the
    // env-racy `ocsf_mode` gate.)
    #[test]
    fn ocsf_lane_routes_class_uid_and_wires_prepare() {
        use vrl::compiler::compile;
        let m = manager();
        let mut parser = make_parser(". = .", None, false);
        parser.name = "apache".into();
        let lane = m.generate_ocsf_lane(
            &parser,
            "apache",
            "apache_parse",
            &["apache_parse.dropped".to_string()],
        );
        let doc: toml::Table = lane.parse().expect("lane is valid TOML");
        let t = doc["transforms"].as_table().unwrap();
        let inputs = |name: &str| -> Vec<String> {
            t[name]["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(inputs("apache_ocsf_split"), ["apache_parse"]);
        assert_eq!(
            t["apache_ocsf_split"]["route"]["ocsf"].as_str().unwrap(),
            "exists(.class_uid) && !exists(.parse_error) && !exists(.metadata.parse_error)"
        );
        assert_eq!(
            inputs("apache_ocsf_failure"),
            ["apache_ocsf_split._unmatched", "apache_parse.dropped"]
        );
        assert_eq!(
            inputs("apache_ocsf_prepare"),
            ["apache_ocsf_split.ocsf", "apache_ocsf_failure"]
        );
        assert!(
            lane.contains(&format!("._nano_parser_id = \"{}\"", parser.id)),
            "{lane}"
        );
        for name in ["apache_ocsf_failure", "apache_ocsf_prepare"] {
            let vrl = t[name]["source"].as_str().unwrap();
            assert!(
                compile(vrl, &vrl::stdlib::all()).is_ok(),
                "{name} VRL failed to compile:\n{vrl}"
            );
        }
    }

    /// NAN-5346: the OCSF render has no UDM `_output` / `_sample`, so nothing a
    /// parser emits can reach `db_parsers_combined` → `logs`; the UDM render is
    /// unchanged (no OCSF components).
    #[test]
    fn ocsf_render_has_no_udm_output_and_udm_render_has_no_ocsf_lane() {
        let m = manager();
        let mut parser = make_parser(". = .", Some(".x = 1"), true);
        parser.sampling_ratio = Some(0.5);
        let ocsf = m.generate_parser_config_for(&parser, true);
        let doc: toml::Table = ocsf.parse().expect("valid TOML");
        let names: Vec<&String> = doc["transforms"].as_table().unwrap().keys().collect();
        assert!(!names.iter().any(|n| n.ends_with("_output") || n.ends_with("_sample")), "{names:?}");
        let failure = doc["transforms"]["test_apache_ocsf_failure"]["inputs"].as_array().unwrap();
        let failure: Vec<&str> = failure.iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(
            failure,
            [
                "test_apache_ocsf_split._unmatched",
                "test_apache_parse.dropped",
                "test_apache_extension.dropped"
            ]
        );

        let udm = m.generate_parser_config_for(&parser, false);
        assert!(udm.contains("[transforms.test_apache_output]"), "{udm}");
        assert!(udm.contains("[transforms.test_apache_sample]"), "{udm}");
        assert!(!udm.contains("_ocsf_"), "{udm}");
    }
}

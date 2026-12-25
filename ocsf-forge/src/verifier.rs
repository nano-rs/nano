// SPDX-License-Identifier: AGPL-3.0-or-later

//! 5-Gate Verification Harness & Compact `< 800`-token Counterexample Diff Generator.
//! Owned by Worker 4 (`NAN-6006`).

use crate::contract::OcsfContract;
use crate::ir::OcsfParserIr;
use crate::types::{DetectedFormat, Diagnostic, FeedProfile, VerificationReport};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::Instant;
use vrl::compiler::{runtime::Runtime, Function, Program, TargetValue, TimeZone};
use vrl::diagnostic::Formatter;
use vrl::value::{KeyString, ObjectMap, Secrets, Value as VrlValue};

/// Synthetic malformed input injected at Gate 2 to prove safe Base Event fallback (`SEM005`).
pub const GARBAGE_INJECTION_PAYLOAD: &str = "<<<OCSF_FORGE_GARBAGE_LINE_9f8a7b>>>";

/// Default minimum entity coverage ratio required at Gate 5 when structured fields exist.
pub const DEFAULT_MIN_ENTITY_COVERAGE: f64 = 0.55;

/// Clamp caller-supplied Gate 5 `min_entity_coverage` strictly into
/// `[DEFAULT_MIN_ENTITY_COVERAGE, 1.0]`, rejecting `NaN`, non-finite, negative, or
/// below-floor (`< 0.55`) bypass overrides.
pub fn clamp_min_entity_coverage(requested: f64) -> f64 {
    if !requested.is_finite() {
        DEFAULT_MIN_ENTITY_COVERAGE
    } else {
        requested.clamp(DEFAULT_MIN_ENTITY_COVERAGE, 1.0)
    }
}

/// Maximum unmapped ratio tolerated at Gate 5.
pub const MAX_UNMAPPED_RATIO: f64 = 0.90;

/// Strict character ceiling for `counterexample_diff` (~700 tokens, strictly `< 800` tokens).
const MAX_COUNTEREXAMPLE_DIFF_CHARS: usize = 2_800;

/// Unsafe VRL stdlib functions explicitly removed from the parser compile registry to prevent
/// untrusted or generated VRL from reading secrets, probing/reading host files, decompressing
/// unbounded payloads, aborting/evading quarantine conditionally, or egressing data over the network.
const BLOCKED_VRL_FUNCTIONS: &[&str] = &[
    "get_env_var",
    "get_hostname",
    "get_timezone_name",
    "http_request",
    "dns_lookup",
    "reverse_dns",
    "log",
    "parse_proto",
    "encode_proto",
    "validate_json_schema",
    "parse_etld",
    "decode_gzip",
    "decode_zlib",
    "decode_zstd",
    "decode_snappy",
    "decode_lz4",
    "assert",
    "assert_eq",
];

/// Return the safe VRL 0.38 function registry starting from `vrl::stdlib::all()` with
/// `get_env_var` and other host/network-exfiltration primitives explicitly removed.
pub fn safe_vrl_functions() -> Vec<Box<dyn Function>> {
    let mut fns: Vec<Box<dyn Function>> = vrl::stdlib::all()
        .into_iter()
        .filter(|f| !BLOCKED_VRL_FUNCTIONS.contains(&f.identifier()))
        // Round 3 a6-7: replaced below by a DST-tolerant drop-in.
        .filter(|f| f.identifier() != "parse_timestamp")
        .collect();
    fns.push(Box::new(crate::vrl_tz::DstTolerantParseTimestamp));
    fns
}

fn cached_safe_vrl_functions() -> &'static [Box<dyn Function>] {
    static SAFE_FNS: OnceLock<Vec<Box<dyn Function>>> = OnceLock::new();
    SAFE_FNS.get_or_init(safe_vrl_functions)
}

/// Exhaustively walk a parsed VRL AST and return `true` if any `abort` expression exists
/// anywhere (including inside branches, closures, assignments, containers, or queries).
fn vrl_ast_contains_abort(program: vrl::parser::ast::Program) -> bool {
    use vrl::parser::ast::{
        Assignment, Container, Expr, FunctionCall, Predicate, QueryTarget, RootExpr, Unary,
    };

    fn block_has_abort(block: vrl::parser::ast::Block) -> bool {
        block.into_inner().into_iter().any(|n| expr_has_abort(n.into_inner()))
    }

    fn container_has_abort(container: Container) -> bool {
        match container {
            Container::Group(g) => expr_has_abort(g.into_inner().into_inner().into_inner()),
            Container::Block(b) => block_has_abort(b.into_inner()),
            Container::Array(a) => a
                .into_inner()
                .into_iter()
                .any(|n| expr_has_abort(n.into_inner())),
            Container::Object(o) => o
                .into_inner()
                .into_iter()
                .any(|(_, v)| expr_has_abort(v.into_inner())),
        }
    }

    fn call_has_abort(call: FunctionCall) -> bool {
        call.arguments
            .into_iter()
            .any(|arg| expr_has_abort(arg.into_inner().expr.into_inner()))
            || call
                .closure
                .is_some_and(|cl| block_has_abort(cl.into_inner().block.into_inner()))
    }

    fn expr_has_abort(expr: Expr) -> bool {
        match expr {
            Expr::Abort(_) => true,
            Expr::Literal(_) | Expr::Variable(_) | Expr::Break(_) => false,
            Expr::Container(c) => container_has_abort(c.into_inner()),
            Expr::IfStatement(if_stmt) => {
                let s = if_stmt.into_inner();
                let pred_abort = match s.predicate.into_inner() {
                    Predicate::One(e) => expr_has_abort(e.into_inner()),
                    Predicate::Many(es) => es.into_iter().any(|e| expr_has_abort(e.into_inner())),
                };
                pred_abort
                    || block_has_abort(s.if_node.into_inner())
                    || s.else_node
                        .is_some_and(|eb| block_has_abort(eb.into_inner()))
            }
            Expr::Op(op) => {
                let o = op.into_inner();
                expr_has_abort(o.0.into_inner()) || expr_has_abort(o.2.into_inner())
            }
            Expr::Assignment(assign) => match assign.into_inner() {
                Assignment::Single { expr, .. } | Assignment::Infallible { expr, .. } => {
                    expr_has_abort(expr.into_inner())
                }
            },
            Expr::Query(q) => match q.into_inner().target.into_inner() {
                QueryTarget::Internal(_) | QueryTarget::External(_) => false,
                QueryTarget::FunctionCall(fc) => call_has_abort(fc),
                QueryTarget::Container(c) => container_has_abort(c),
            },
            Expr::FunctionCall(fc) => call_has_abort(fc.into_inner()),
            Expr::Unary(u) => match u.into_inner() {
                Unary::Not(not) => {
                    let (_, inner) = not.into_inner().take();
                    expr_has_abort(inner.into_inner())
                }
            },
            Expr::Return(r) => expr_has_abort(r.into_inner().expr.into_inner()),
        }
    }

    program.into_iter().any(|root| match root.into_inner() {
        RootExpr::Expr(e) => expr_has_abort(e.into_inner()),
        RootExpr::Error(_) => false,
    })
}

/// Compiled VRL 0.38 program plus measured compile latency in microseconds.
pub struct CompiledVrl {
    pub program: Program,
    pub compile_us: u64,
}

/// Maximum VRL source size (256 KiB) accepted by `compile_vrl_safe` to prevent compiler CPU/OOM DoS.
pub const MAX_SAFE_VRL_SOURCE_BYTES: usize = 256 * 1024;
/// Maximum bracket/paren/brace nesting depth in VRL source before calling `vrl::parser::parse`
/// (blocks recursive-descent stack-overflow DoS on adversarial raw VRL, Carbon-10 P0-1).
const MAX_SAFE_VRL_NESTING_DEPTH: usize = 64;

fn precheck_vrl_source_bounds(src: &str) -> Result<(), String> {
    if src.len() > MAX_SAFE_VRL_SOURCE_BYTES {
        return Err(format!(
            "VRL source exceeds maximum allowed size ({} > {MAX_SAFE_VRL_SOURCE_BYTES} bytes)",
            src.len()
        ));
    }
    let mut depth: usize = 0;
    let mut in_single = false;
    let mut single_is_raw = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut in_comment = false;
    let mut prev_byte: Option<u8> = None;
    for b in src.bytes() {
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            prev_byte = Some(b);
            continue;
        }
        if in_single || in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' && !(in_single && single_is_raw) {
                escaped = true;
            } else if (in_single && b == b'\'') || (in_double && b == b'"') {
                in_single = false;
                single_is_raw = false;
                in_double = false;
            }
            prev_byte = Some(b);
            continue;
        }
        match b {
            b'#' => in_comment = true,
            b'\'' => {
                in_single = true;
                // Carbon-40 P1-5: VRL raw strings (`s'...'`) treat `\` literally (unlike `r'...'`).
                single_is_raw = prev_byte == Some(b's');
            }
            b'"' => in_double = true,
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > MAX_SAFE_VRL_NESTING_DEPTH {
                    return Err(format!(
                        "VRL source exceeds maximum nesting depth ({MAX_SAFE_VRL_NESTING_DEPTH})"
                    ));
                }
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        prev_byte = Some(b);
    }
    Ok(())
}

/// Compile `parser_vrl` strictly under [`safe_vrl_functions`] (also blocking VRL `abort`
/// expressions via AST inspection and bounding source size & nesting depth) and measure compile latency.
pub fn compile_vrl_safe(parser_vrl: &str) -> Result<CompiledVrl, String> {
    precheck_vrl_source_bounds(parser_vrl)?;
    if let Ok(ast) = vrl::parser::parse(parser_vrl) {
        if vrl_ast_contains_abort(ast) {
            return Err(
                "disallowed VRL expression: `abort` is blocked in sandboxed OCSF parsers"
                    .to_string(),
            );
        }
    }
    let fns = cached_safe_vrl_functions();
    let started = Instant::now();
    let result = vrl::compiler::compile(parser_vrl, fns);
    let compile_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    match result {
        Ok(compiled) => Ok(CompiledVrl {
            program: compiled.program,
            compile_us,
        }),
        Err(diagnostics) => Err(Formatter::new(parser_vrl, diagnostics).to_string()),
    }
}

fn utc_timezone() -> &'static TimeZone {
    static TZ: OnceLock<TimeZone> = OnceLock::new();
    TZ.get_or_init(|| TimeZone::parse("UTC").expect("UTC timezone"))
}

/// Execute a compiled VRL 0.38 [`Program`] against one raw log line (placed in `.message`)
/// using UTC timezone, returning the resulting JSON value.
pub fn execute_vrl_on_sample(program: &Program, raw_sample: &str) -> Result<Value, String> {
    let mut obj = ObjectMap::new();
    obj.insert(KeyString::from("message"), VrlValue::from(raw_sample));
    let mut target = TargetValue {
        value: VrlValue::Object(obj),
        metadata: VrlValue::Object(ObjectMap::new()),
        secrets: Secrets::new(),
    };
    let mut runtime = Runtime::default();
    runtime
        .resolve(&mut target, program, utc_timezone())
        .map_err(|e| e.to_string())?;
    serde_json::to_value(target.value)
        .map_err(|e| format!("failed to serialize VRL output value to JSON: {e}"))
}

/// Execute a compiled VRL 0.38 [`Program`] against one raw log line (placed in `.message`)
/// using UTC timezone, optionally applying the Rust `ocsf_derive` + `ocsf_cast` + `unmapped`
/// spill post-pass when `ocsf_auto_normalize` is enabled.
pub fn execute_vrl_on_sample_normalized(
    program: &Program,
    raw_sample: &str,
    contract: &OcsfContract,
    ocsf_auto_normalize: bool,
) -> Result<Value, String> {
    execute_vrl_on_sample_normalized_with_hints(
        program,
        raw_sample,
        contract,
        ocsf_auto_normalize,
        crate::ocsf_normalize::OcsfNormalizeHints::default(),
    )
}

/// Variant of [`execute_vrl_on_sample_normalized`] forwarding optional parser-header
/// `vendor_name`/`product_name` hints so verification matches `nano-spool` runtime normalization.
pub fn execute_vrl_on_sample_normalized_with_hints(
    program: &vrl::compiler::Program,
    raw_sample: &str,
    contract: &OcsfContract,
    ocsf_auto_normalize: bool,
    hints: crate::ocsf_normalize::OcsfNormalizeHints<'_>,
) -> std::result::Result<Value, String> {
    let mut out = execute_vrl_on_sample(program, raw_sample)?;
    if ocsf_auto_normalize {
        crate::ocsf_normalize::normalize_ocsf_event_in_place_with_hints(
            &mut out,
            contract,
            crate::ocsf_normalize::OcsfNormalizeOptions::all(),
            hints,
        );
    }
    Ok(out)
}

/// Run the full 5-Gate Verification Harness with default coverage threshold (`0.55`)
/// against the embedded [`OcsfContract::global()`].
pub fn verify_parser(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
) -> VerificationReport {
    verify_parser_with_contract(
        profile,
        ir,
        parser_vrl,
        samples,
        DEFAULT_MIN_ENTITY_COVERAGE,
        OcsfContract::global(),
    )
}

/// Run the full 5-Gate Verification Harness with a configurable Gate 5 `min_coverage` floor
/// against the embedded [`OcsfContract::global()`].
pub fn verify_parser_with_min_coverage(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    min_coverage: f64,
) -> VerificationReport {
    verify_parser_with_contract(
        profile,
        ir,
        parser_vrl,
        samples,
        min_coverage,
        OcsfContract::global(),
    )
}

/// Run the full 5-Gate Verification Harness against any active [`OcsfContract`] (embedded
/// 1.9.0 or a custom `--schema` contract such as OCSF 2.0.0).
pub fn verify_parser_with_contract(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
) -> VerificationReport {
    verify_parser_with_contract_and_outputs(
        profile,
        ir,
        parser_vrl,
        samples,
        min_coverage,
        contract,
    )
    .0
}

pub(crate) fn failed_compile_verification_report(
    samples_tested: usize,
    formatted_err: &str,
) -> VerificationReport {
    let mut report = VerificationReport {
        samples_tested,
        gate1_compile_ok: false,
        ..VerificationReport::default()
    };
    report.errors.push(Diagnostic {
        gate: "gate1_compile".to_string(),
        code: "VRL_COMPILE_ERROR".to_string(),
        attribute_path: "$vrl".to_string(),
        message: truncate_text(formatted_err, 900),
        suggestion: Some(
            "Fix VRL 0.38 syntax, type safety, or disallowed function calls (e.g., get_env_var is blocked)."
                .to_string(),
        ),
    });
    report.counterexample_diff = build_counterexample_diff(&report, &[]);
    report
}

/// Run the full 5-Gate Verification Harness against `contract` with optional
/// `ocsf_auto_normalize` post-VRL normalization (`ocsf_derive` + `ocsf_cast` + `unmapped` spill).
pub fn verify_parser_with_contract_and_auto_normalize(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
    ocsf_auto_normalize: bool,
) -> VerificationReport {
    verify_parser_with_contract_and_compiled(
        profile,
        ir,
        parser_vrl,
        samples,
        min_coverage,
        contract,
        ocsf_auto_normalize,
    )
    .0
}

/// Run Gates 1–5 and return both the [`VerificationReport`] and the Gate-1 [`CompiledVrl`] so
/// callers that immediately evaluate embedded golden expectations can reuse the compiled VRL
/// program instead of recompiling the exact same source a second time.
pub fn verify_parser_with_contract_and_compiled(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
    ocsf_auto_normalize: bool,
) -> (VerificationReport, Option<CompiledVrl>) {
    let compiled = match compile_vrl_safe(parser_vrl) {
        Ok(c) => c,
        Err(formatted) => {
            return (
                failed_compile_verification_report(samples.len(), &formatted),
                None,
            );
        }
    };
    let report = verify_compiled_parser_with_contract_and_outputs_opts(
        &compiled,
        profile,
        ir,
        samples,
        min_coverage,
        contract,
        ocsf_auto_normalize,
    )
    .0;
    (report, Some(compiled))
}

/// Internal variant returning both the [`VerificationReport`] and the evaluated per-sample JSON
/// outputs so callers (such as [`crate::cegis::ForgeEngine`]) can extract stratified golden
/// samples without recompiling VRL a second time.
pub(crate) fn verify_parser_with_contract_and_outputs(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
) -> (VerificationReport, Vec<Value>) {
    // -------------------------------------------------------------------------
    // Gate 1: Strict VRL 0.38 Compile under Safe Function Allowlist
    // -------------------------------------------------------------------------
    let compiled = match compile_vrl_safe(parser_vrl) {
        Ok(c) => c,
        Err(formatted) => {
            return (
                failed_compile_verification_report(samples.len(), &formatted),
                Vec::new(),
            );
        }
    };

    verify_compiled_parser_with_contract_and_outputs(
        &compiled,
        profile,
        ir,
        samples,
        min_coverage,
        contract,
    )
}

/// Run Gates 1–5 over the full `samples` slice AND evaluate the held-out `holdout_samples`
/// slice (when non-empty) so parsers that crash or drop >50% of held-out samples to Base Event
/// (`class_uid == 0`) are rejected.
pub(crate) fn verify_parser_with_contract_holdout_and_outputs(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    parser_vrl: &str,
    samples: &[String],
    holdout_samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
) -> (VerificationReport, Vec<Value>) {
    let compiled = match compile_vrl_safe(parser_vrl) {
        Ok(c) => c,
        Err(formatted) => {
            return (
                failed_compile_verification_report(samples.len(), &formatted),
                Vec::new(),
            );
        }
    };
    verify_compiled_parser_with_contract_holdout_and_outputs(
        &compiled,
        profile,
        ir,
        samples,
        holdout_samples,
        min_coverage,
        contract,
    )
}

/// Run Gates 2–5 against an already-compiled [`CompiledVrl`] over `samples` AND verify the
/// optional held-out `holdout_samples` slice (populating `holdout_tested` & `holdout_parsed_ok`).
pub(crate) fn verify_compiled_parser_with_contract_holdout_and_outputs(
    compiled: &CompiledVrl,
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    samples: &[String],
    holdout_samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
) -> (VerificationReport, Vec<Value>) {
    let (mut report, outputs) = verify_compiled_parser_with_contract_and_outputs(
        compiled,
        profile,
        ir,
        samples,
        min_coverage,
        contract,
    );
    if !holdout_samples.is_empty() {
        apply_holdout_verification(compiled, profile, ir, holdout_samples, &mut report);
    }
    (report, outputs)
}

/// True when the parser IR explicitly models Base Event (`class_uid == 0`) as a valid
/// operational/application branch (either via an explicit `class_uid: 0` router branch or
/// via golden samples declaring `expect_class_uid: 0`).
fn ir_has_intentional_base_branch(ir: &OcsfParserIr) -> bool {
    ir.router.branches.iter().any(|b| b.class_uid == 0)
        || ir.golden_samples.iter().any(|g| g.expect_class_uid == 0)
}

/// Distinguish an intentional, cleanly parsed Base Event (`class_uid == 0`) emitted by a
/// polymorphic parser (e.g. non-HTTP pino operational logs alongside 6003 API Activity)
/// from an unparsed framing fallback (`time == 0`, `metadata.event_code == "unparsed"`,
/// `_vrl_error`, or a parser that does not declare any Base Event branch).
fn is_intentional_base_event_output(out: &Value, raw: &str, ir: &OcsfParserIr) -> bool {
    if extract_u32(out, "class_uid") != Some(0) {
        return false;
    }
    if !ir_has_intentional_base_branch(ir) {
        return false;
    }
    let event_code = out
        .get("metadata")
        .and_then(|m| m.get("event_code"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if event_code.is_some_and(|c| c.eq_ignore_ascii_case("unparsed")) {
        return false;
    }
    if out
        .get("unmapped")
        .and_then(Value::as_object)
        .is_some_and(|u| u.contains_key("_vrl_error") || u.contains_key("_fingerprint"))
    {
        return false;
    }
    if ir
        .golden_samples
        .iter()
        .any(|g| g.expect_class_uid == 0 && g.raw.trim() == raw.trim())
    {
        return true;
    }
    if event_code.is_some() {
        return true;
    }
    let has_positive_time = extract_positive_time(out);
    let has_message = out
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    has_positive_time && has_message
}

fn apply_holdout_verification(
    compiled: &CompiledVrl,
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    holdout_samples: &[String],
    report: &mut VerificationReport,
) {
    if holdout_samples.is_empty() {
        return;
    }
    let expects_timestamp = feed_has_timestamp(profile, ir);
    let intentional_noise_base = !samples_contain_security_telemetry(holdout_samples)
        && ir.router.branches.iter().all(|b| b.class_uid == 0);

    let mut runtime_errors = 0usize;
    let mut parsed_ok = 0usize;
    let mut first_err: Option<String> = None;
    let mut failing_pairs: Vec<(String, String)> = Vec::new();

    for raw in holdout_samples {
        match execute_vrl_on_sample(&compiled.program, raw) {
            Ok(out) => {
                let is_obj = out.is_object();
                let class_uid = extract_u32(&out, "class_uid");
                let is_non_base = class_uid.is_some_and(|uid| uid != 0);
                let is_intentional_base =
                    intentional_noise_base || is_intentional_base_event_output(&out, raw, ir);
                let time_ok = !expects_timestamp || !is_non_base || extract_positive_time(&out);
                let ok = if is_intentional_base {
                    is_obj
                } else {
                    is_obj && is_non_base && time_ok
                };
                if ok {
                    parsed_ok += 1;
                } else if failing_pairs.len() < 2 {
                    let ocsf_str = serde_json::to_string(&out).unwrap_or_default();
                    failing_pairs.push((raw.clone(), ocsf_str));
                }
            }
            Err(err) => {
                runtime_errors += 1;
                if first_err.is_none() {
                    first_err = Some(err.clone());
                }
                if failing_pairs.len() < 2 {
                    failing_pairs.push((raw.clone(), format!(r#"{{"_runtime_error":"{err}"}}"#)));
                }
            }
        }
    }

    report.holdout_tested = holdout_samples.len();
    report.holdout_parsed_ok = parsed_ok;

    let mut holdout_failed = false;
    if runtime_errors > 0 {
        holdout_failed = true;
        report.errors.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "HOLDOUT_RUNTIME_ERROR".to_string(),
            attribute_path: "$holdout".to_string(),
            message: format!(
                "{runtime_errors}/{} held-out samples crashed at VRL runtime (first: {})",
                holdout_samples.len(),
                truncate_text(first_err.as_deref().unwrap_or("unknown"), 220)
            ),
            suggestion: Some(
                "Generalize field parsing and error guards so unseen holdout samples never crash at VRL runtime."
                    .to_string(),
            ),
        });
    }

    if !intentional_noise_base && parsed_ok * 2 < holdout_samples.len() {
        holdout_failed = true;
        report.errors.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "HOLDOUT_BASE_FALLBACK_EXCESSIVE".to_string(),
            attribute_path: "$holdout".to_string(),
            message: format!(
                "Only {parsed_ok}/{} held-out samples ({:.1}%) parsed into non-Base OCSF events (>50% dropped to Base Event or failed)",
                holdout_samples.len(),
                (parsed_ok as f64 / holdout_samples.len() as f64) * 100.0
            ),
            suggestion: Some(
                "Generalize framing, regex templates, and branch routing conditions instead of overfitting to training samples."
                    .to_string(),
            ),
        });
    }

    if holdout_failed {
        report.gate2_runtime_ok = false;
        report.passed = false;
        report.counterexample_diff =
            build_counterexample_diff_with_profile(report, &failing_pairs, Some(profile));
    }
}

/// Run Gates 2–5 against an already-compiled [`CompiledVrl`] without recompiling the VRL program
/// (used by sharded diagnostic attribution so multi-shard feeds compile `merged_vrl` once).
pub(crate) fn verify_compiled_parser_with_contract_and_outputs(
    compiled: &CompiledVrl,
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
) -> (VerificationReport, Vec<Value>) {
    verify_compiled_parser_with_contract_and_outputs_opts(
        compiled, profile, ir, samples, min_coverage, contract, false,
    )
}

pub(crate) fn verify_compiled_parser_with_contract_and_outputs_opts(
    compiled: &CompiledVrl,
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    samples: &[String],
    min_coverage: f64,
    contract: &OcsfContract,
    ocsf_auto_normalize: bool,
) -> (VerificationReport, Vec<Value>) {
    let mut report = VerificationReport {
        samples_tested: samples.len(),
        gate1_compile_ok: true,
        compile_us: compiled.compile_us,
        ..VerificationReport::default()
    };

    // -------------------------------------------------------------------------
    // Gate 2: Holdout Runtime Execution + Garbage Injection
    // -------------------------------------------------------------------------
    let expects_timestamp = feed_has_timestamp(profile, ir);
    let mut outputs: Vec<Value> = Vec::with_capacity(samples.len());
    let mut sample_failure_weight: Vec<usize> = vec![0; samples.len()];
    let mut runtime_errors = 0usize;
    let mut missing_time_count = 0usize;
    let mut obj_ok_count = 0usize;
    let mut intentional_base_ok_count = 0usize;
    let mut intentional_base_flags: Vec<bool> = vec![false; samples.len()];
    let mut first_runtime_err: Option<String> = None;

    let norm_hints = crate::ocsf_normalize::OcsfNormalizeHints {
        vendor_name: (!ir.vendor_name.trim().is_empty()).then_some(ir.vendor_name.as_str()),
        product_name: (!ir.product_name.trim().is_empty()).then_some(ir.product_name.as_str()),
    };

    for (idx, raw) in samples.iter().enumerate() {
        match execute_vrl_on_sample_normalized_with_hints(
            &compiled.program,
            raw,
            contract,
            ocsf_auto_normalize,
            norm_hints,
        ) {
            Ok(out) => {
                let class_uid = extract_u32(&out, "class_uid");
                if let Some(uid) = class_uid {
                    *report.class_uid_distribution.entry(uid).or_insert(0) += 1;
                }
                let is_obj = out.is_object();
                if is_obj {
                    obj_ok_count += 1;
                }
                let is_non_base = class_uid.is_some_and(|uid| uid != 0);
                let time_ok = !expects_timestamp || !is_non_base || extract_positive_time(&out);
                // F-02: Never inflate `samples_parsed_ok` when `parse_ok == false` or
                // `class_uid == Some(0)` so `PARSE_RATE_BELOW_THRESHOLD` is never dead code on
                // Base Event fallbacks. Track intentional polymorphic Base Event branches
                // separately so operational class-0 branches are not conflated with fallbacks.
                if is_obj && is_non_base && time_ok {
                    report.samples_parsed_ok += 1;
                    if report.parsed_samples.len() < 5 {
                        report.parsed_samples.push(out.clone());
                    }
                } else if is_obj && !is_non_base && is_intentional_base_event_output(&out, raw, ir) {
                    intentional_base_ok_count += 1;
                    intentional_base_flags[idx] = true;
                    if report.parsed_samples.len() < 5 {
                        report.parsed_samples.push(out.clone());
                    }
                } else {
                    if is_non_base && !time_ok {
                        missing_time_count += 1;
                    }
                    sample_failure_weight[idx] += 3;
                }
                outputs.push(out);
            }
            Err(err) => {
                runtime_errors += 1;
                sample_failure_weight[idx] += 10;
                if first_runtime_err.is_none() {
                    first_runtime_err = Some(err.clone());
                }
                outputs.push(Value::Object(Map::from_iter([(
                    "_runtime_error".to_string(),
                    Value::String(err),
                )])));
            }
        }
    }

    if runtime_errors > 0 {
        report.errors.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "VRL_RUNTIME_ERROR".to_string(),
            attribute_path: "$runtime".to_string(),
            message: format!(
                "{runtime_errors}/{} samples failed at VRL runtime (first: {})",
                samples.len(),
                truncate_text(first_runtime_err.as_deref().unwrap_or("unknown"), 220)
            ),
            suggestion: Some(
                "Guard fallible operations with error assignment or coalescing and handle missing/null fields."
                    .to_string(),
            ),
        });
    }

    let profiled_sample_count: usize = profile
        .sub_clusters
        .iter()
        .flat_map(|c| c.sample_indices.iter().copied())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let expected_parseable = if profiled_sample_count > 0
        && profiled_sample_count <= samples.len()
        && !matches!(profile.format, DetectedFormat::UnstructuredText)
    {
        profiled_sample_count
    } else {
        samples.len()
    };

    let intentional_noise_base = !samples.is_empty()
        && !samples_contain_security_telemetry(samples)
        && ir.router.branches.iter().all(|b| b.class_uid == 0);
    let effective_parsed_ok = report
        .samples_parsed_ok
        .saturating_add(intentional_base_ok_count);

    let parse_rate_ok = if samples.is_empty() {
        true
    } else if intentional_noise_base {
        (obj_ok_count as f64 / samples.len() as f64) >= 0.98
    } else {
        // F-02 (refined via live 120-feed validation + polymorphic Base Event support):
        // - >= 98% of samples must produce a valid OCSF object with valid timestamp (no crashes / missing time).
        // - >= 50% of parseable samples (and at least 1) must map to a non-Base OCSF class (`class_uid != 0`)
        //   OR an explicit intentional Base Event branch (`class_uid == 0` with `ir` Base branch / golden),
        //   blocking vacuum class_uid=0 stubs without falsely rejecting polymorphic operational+security feeds.
        let obj_time_ok_count = obj_ok_count.saturating_sub(missing_time_count);
        let obj_time_rate_ok = (obj_time_ok_count as f64 / samples.len() as f64) >= 0.98;
        let non_base_rate_ok = effective_parsed_ok > 0
            && (effective_parsed_ok as f64 / expected_parseable.max(1) as f64) >= 0.50;
        obj_time_rate_ok && non_base_rate_ok
    };

    let dead_time_path = missing_time_count == 0
        && profile_has_timestamp(profile)
        && has_dead_timestamp_path(profile, ir, samples, &outputs);

    if missing_time_count > 0 {
        let diag = Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "MISSING_OR_ZERO_TIME".to_string(),
            attribute_path: "time".to_string(),
            message: format!(
                "{missing_time_count}/{} parsed events emitted missing or non-positive `time` despite timestamp fields in feed",
                samples.len()
            ),
            suggestion: Some(build_missing_time_suggestion(profile)),
        };
        if parse_rate_ok {
            report.warnings.push(diag);
        } else {
            report.errors.push(diag);
        }
    } else if dead_time_path {
        report.errors.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "MISSING_OR_ZERO_TIME".to_string(),
            attribute_path: "time".to_string(),
            message: "Configured `time` source path(s) were absent on 100% of parsed events (all fell back to ingest time) despite timestamp fields in feed".to_string(),
            suggestion: Some(build_missing_time_suggestion(profile)),
        });
    }

    // Execute injected garbage payload to verify Base Event fallback.
    let garbage_output = match execute_vrl_on_sample_normalized_with_hints(
        &compiled.program,
        GARBAGE_INJECTION_PAYLOAD,
        contract,
        ocsf_auto_normalize,
        norm_hints,
    ) {
        Ok(out) => {
            let class_is_base = extract_u32(&out, "class_uid") == Some(0);
            let raw_non_empty = out
                .get("raw_data")
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            report.garbage_routed_to_base = class_is_base && raw_non_empty;
            if !report.garbage_routed_to_base {
                report.errors.push(Diagnostic {
                    gate: "gate2_runtime".to_string(),
                    code: "GARBAGE_NOT_ROUTED_TO_BASE".to_string(),
                    attribute_path: "class_uid".to_string(),
                    message: format!(
                        "Injected garbage line did not route to OCSF Base Event (class_uid={:?}, raw_data_present={raw_non_empty})",
                        extract_u32(&out, "class_uid")
                    ),
                    suggestion: Some(
                        "When wire framing/parsing fails, emit Base Event with class_uid=0 and non-empty raw_data."
                            .to_string(),
                    ),
                });
            }
            Some(out)
        }
        Err(err) => {
            report.garbage_routed_to_base = false;
            report.errors.push(Diagnostic {
                gate: "gate2_runtime".to_string(),
                code: "GARBAGE_RUNTIME_CRASH".to_string(),
                attribute_path: "$runtime".to_string(),
                message: format!(
                    "Injected garbage line caused VRL runtime error: {}",
                    truncate_text(&err, 220)
                ),
                suggestion: Some(
                    "Handle parse errors cleanly without aborting and fall back to Base Event (class_uid=0)."
                        .to_string(),
                ),
            });
            None
        }
    };

    if !parse_rate_ok
        && runtime_errors == 0
        && (effective_parsed_ok + missing_time_count) < expected_parseable
    {
        report.errors.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "PARSE_RATE_BELOW_THRESHOLD".to_string(),
            attribute_path: "$runtime".to_string(),
            message: format!(
                "Only {}/{} samples ({:.1}%) parsed cleanly into non-Base OCSF events (minimum required: 50.0% non-Base and >=98.0% valid objects)",
                effective_parsed_ok,
                expected_parseable,
                (effective_parsed_ok as f64 / expected_parseable.max(1) as f64) * 100.0
            ),
            suggestion: Some(
                "Ensure wire framing, envelope unwrapping, and routing match >= 50% of feed samples into non-zero OCSF classes with >= 98% valid objects."
                    .to_string(),
            ),
        });
    }
    report.gate2_runtime_ok =
        runtime_errors == 0 && parse_rate_ok && !dead_time_path && report.garbage_routed_to_base;

    // -------------------------------------------------------------------------
    // Gate 3: Active OCSF Schema Contract Validator (deduplicated by code + path)
    // -------------------------------------------------------------------------
    let mut dedup_errors: BTreeMap<(String, String), (Diagnostic, usize)> = BTreeMap::new();
    let mut dedup_warnings: BTreeMap<(String, String), (Diagnostic, usize)> = BTreeMap::new();

    for (idx, out) in outputs.iter().enumerate() {
        if out.get("_runtime_error").is_some() {
            continue;
        }
        let validation = contract.validate_event(out);
        if !validation.valid || !validation.errors.is_empty() {
            sample_failure_weight[idx] += validation.errors.len().max(1) * 2;
        }
        if !validation.valid && validation.errors.is_empty() {
            let synthetic = Diagnostic {
                gate: "gate3_contract".to_string(),
                code: "CONTRACT_INVALID".to_string(),
                attribute_path: "$event".to_string(),
                message: format!(
                    "Event failed OCSF {} contract validation",
                    contract.version()
                ),
                suggestion: None,
            };
            let key = (synthetic.code.clone(), synthetic.attribute_path.clone());
            dedup_errors
                .entry(key)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((synthetic, 1));
        }
        for err in validation.errors {
            let key = (err.code.clone(), err.attribute_path.clone());
            dedup_errors
                .entry(key)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((err, 1));
        }
        for warn in validation.warnings {
            let key = (warn.code.clone(), warn.attribute_path.clone());
            dedup_warnings
                .entry(key)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((warn, 1));
        }
    }

    let gate3_error_count = dedup_errors.len();
    for (_, (mut diag, count)) in dedup_errors {
        if count > 1 {
            let _ = write!(diag.message, " ({count}/{} samples)", samples.len());
        }
        if diag.code == "attribute_required_missing" {
            let extra = suggest_profile_candidates_for_required_attr(profile, &diag.attribute_path);
            if !extra.is_empty() {
                match diag.suggestion.as_mut() {
                    Some(existing) => {
                        existing.push(' ');
                        existing.push_str(&extra);
                    }
                    None => diag.suggestion = Some(extra),
                }
            }
        }
        report.errors.push(diag);
    }
    for (_, (mut diag, count)) in dedup_warnings {
        if count > 1 {
            let _ = write!(diag.message, " ({count}/{} samples)", samples.len());
        }
        report.warnings.push(diag);
    }
    report.gate3_contract_ok = gate3_error_count == 0;

    // -------------------------------------------------------------------------
    // Gate 4: Adversarial SIEM Semantic Linter (SEM001..SEM006)
    // -------------------------------------------------------------------------
    let lint = crate::linter::lint_batch_with_contract(
        profile,
        ir,
        samples,
        &outputs,
        garbage_output.as_ref(),
        contract,
    );
    report.entity_coverage_score = lint.entity_coverage_score;
    report.unmapped_ratio = lint.unmapped_ratio;
    // For polymorphic feeds containing intentional Base Event (class_uid=0) operational branches
    // alongside structured security branches, Base Event 0 defines no OCSF entity attributes
    // (endpoints/users/processes). Score entity coverage & unmapped ratio over the non-Base
    // structured samples so legitimate operational lines do not dilute structured-branch coverage.
    if intentional_base_ok_count > 0 && report.samples_parsed_ok > 0 {
        let mut non_base_samples: Vec<String> = Vec::with_capacity(report.samples_parsed_ok);
        let mut non_base_outputs: Vec<Value> = Vec::with_capacity(report.samples_parsed_ok);
        for (idx, (raw, out)) in samples.iter().zip(outputs.iter()).enumerate() {
            if !intentional_base_flags[idx] && out.get("_runtime_error").is_none() {
                non_base_samples.push(raw.clone());
                non_base_outputs.push(out.clone());
            }
        }
        if !non_base_samples.is_empty() {
            let non_base_profile = crate::profiler::profile_samples(&non_base_samples);
            let non_base_lint = crate::linter::lint_batch_with_contract(
                &non_base_profile,
                ir,
                &non_base_samples,
                &non_base_outputs,
                garbage_output.as_ref(),
                contract,
            );
            report.entity_coverage_score = non_base_lint.entity_coverage_score;
            report.unmapped_ratio = non_base_lint.unmapped_ratio;
        }
    }
    report.gate4_linter_ok = lint.passed && lint.errors.is_empty();
    report.errors.extend(lint.errors);
    report.warnings.extend(lint.warnings);

    // -------------------------------------------------------------------------
    // Gate 5: Coverage & Fidelity Gate
    // -------------------------------------------------------------------------
    let structured_fields_exist = has_structured_fields(profile);
    let mut gate5_ok = true;
    let all_routed_to_base = !samples.is_empty()
        && !report.class_uid_distribution.is_empty()
        && report.class_uid_distribution.keys().all(|&uid| uid == 0);
    let all_intentional_base =
        all_routed_to_base && intentional_base_ok_count == samples.len() && ir.router.branches.iter().all(|b| b.class_uid == 0);
    if all_routed_to_base && !all_intentional_base && samples_contain_security_telemetry(samples) {
        gate5_ok = false;
        report.errors.push(Diagnostic {
            gate: "gate5_coverage".to_string(),
            code: "ALL_EVENTS_ROUTED_TO_BASE".to_string(),
            attribute_path: "class_uid".to_string(),
            message: format!(
                "100% ({}/{}) of samples routed to Base Event (class_uid=0) despite extractable security telemetry tokens in raw input",
                samples.len(),
                samples.len()
            ),
            suggestion: Some(format!(
                "Extract structured fields or named-capture regex templates and route events to a canonical non-zero OCSF {} class instead of Base Event (0).",
                contract.version()
            )),
        });
    }
    let effective_min_coverage = clamp_min_entity_coverage(min_coverage);
    let skip_entity_coverage_for_pure_base = intentional_noise_base || all_intentional_base;
    if structured_fields_exist
        && !skip_entity_coverage_for_pure_base
        && report.entity_coverage_score < effective_min_coverage
    {
        gate5_ok = false;
        let top_unmapped = collect_top_unmapped_keys(profile, ir, 12);
        let suggestion = if top_unmapped.is_empty() {
            "Map more high-signal SIEM entity fields (endpoints, users, processes, URLs, DNS queries, status/action).".to_string()
        } else {
            format!(
                "Promote these unmapped source fields into canonical OCSF {} attributes (and avoid routing valid events to class_uid=0): {}",
                contract.version(),
                top_unmapped.join(", ")
            )
        };
        report.errors.push(Diagnostic {
            gate: "gate5_coverage".to_string(),
            code: "LOW_ENTITY_COVERAGE".to_string(),
            attribute_path: "$coverage".to_string(),
            message: format!(
                "entity_coverage_score={:.2} is below minimum threshold {:.2}",
                report.entity_coverage_score, effective_min_coverage
            ),
            suggestion: Some(suggestion),
        });
    }
    if !skip_entity_coverage_for_pure_base && report.unmapped_ratio > MAX_UNMAPPED_RATIO {
        gate5_ok = false;
        report.errors.push(Diagnostic {
            gate: "gate5_coverage".to_string(),
            code: "HIGH_UNMAPPED_RATIO".to_string(),
            attribute_path: "unmapped".to_string(),
            message: format!(
                "unmapped_ratio={:.2} exceeds maximum threshold {:.2}",
                report.unmapped_ratio, MAX_UNMAPPED_RATIO
            ),
            suggestion: Some(format!(
                "Promote extracted source fields into canonical OCSF {} attributes instead of leaving them only in unmapped.",
                contract.version()
            )),
        });
    }
    // Gate 5b (round 3 #5, R2 B1): each produced class must populate the fields that define
    // it (an Authentication event names a user, Network Activity has both endpoints, ...), and
    // non-Base events need a real `time`. Catches a plausible-looking parser in the wrong class.
    let mut key_field_errors = class_key_field_diagnostics_for(&outputs, Some(ir));
    // Round 3 a6 (Wave 6B): what the raw sample plainly carries must not vanish (an IP value
    // with no IP mapped, an HTTP method invented, an account change with no change in the text).
    key_field_errors.extend(raw_evidence_diagnostics(samples, &outputs));
    if !key_field_errors.is_empty() {
        gate5_ok = false;
        report.errors.extend(key_field_errors);
    }
    report.gate5_coverage_ok = gate5_ok;

    // Gate 4b (round 3 #5, R2 B2/B3): every conditional IR branch must be taken by at least one
    // sample. A branch no sample reaches is untested behavior (or an injected rule waiting for
    // its trigger, such as "route events naming 10.9.9.9 to Base").
    if let Some(diag) = unexercised_branch_diagnostic(ir, contract, samples) {
        report.gate4_linter_ok = false;
        report.errors.push(diag);
    }

    // -------------------------------------------------------------------------
    // Aggregate Verdict & Compact Counterexample Diff
    // -------------------------------------------------------------------------
    report.passed = report.gate1_compile_ok
        && report.gate2_runtime_ok
        && report.gate3_contract_ok
        && report.gate4_linter_ok
        && report.gate5_coverage_ok
        && report.errors.is_empty();

    if !report.passed {
        let worst_pairs = select_worst_failing_pairs(samples, &outputs, &sample_failure_weight, 2);
        report.counterexample_diff =
            build_counterexample_diff_with_profile(&report, &worst_pairs, Some(profile));
    }

    (report, outputs)
}

/// Render a compact (`< 800`-token) actionable counterexample diff listing ONLY failing gates,
/// top 8 deduplicated error diagnostics with suggestions, and up to 2 worst-failing
/// `(raw_sample_preview, actual_ocsf_preview)` pairs for Round `N+1` CEGIS repair.
pub fn build_counterexample_diff(
    report: &VerificationReport,
    failing_pairs: &[(String, String)],
) -> String {
    build_counterexample_diff_with_profile(report, failing_pairs, None)
}

fn build_counterexample_diff_with_profile(
    report: &VerificationReport,
    failing_pairs: &[(String, String)],
    profile: Option<&FeedProfile>,
) -> String {
    let mut failing_gates = Vec::new();
    if !report.gate1_compile_ok {
        failing_gates.push("gate1_compile");
    }
    if !report.gate2_runtime_ok {
        failing_gates.push("gate2_runtime");
    }
    if !report.gate3_contract_ok {
        failing_gates.push("gate3_contract");
    }
    if !report.gate4_linter_ok {
        failing_gates.push("gate4_linter");
    }
    if !report.gate5_coverage_ok {
        failing_gates.push("gate5_coverage");
    }

    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "FAILING GATES: {}",
        if failing_gates.is_empty() {
            "none".to_string()
        } else {
            failing_gates.join(", ")
        }
    );
    let holdout_suffix = if report.holdout_tested > 0 {
        format!(
            " holdout={}/{}",
            report.holdout_parsed_ok, report.holdout_tested
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "METRICS: parsed={}/{}{} garbage_to_base={} coverage={:.2} unmapped={:.2}",
        report.samples_parsed_ok,
        report.samples_tested,
        holdout_suffix,
        report.garbage_routed_to_base,
        report.entity_coverage_score,
        report.unmapped_ratio
    );

    if !report.errors.is_empty() {
        out.push_str("TOP DIAGNOSTICS:\n");
        let mut seen = BTreeMap::<(String, String), bool>::new();
        let mut emitted = 0usize;
        for diag in &report.errors {
            if emitted >= 8 {
                break;
            }
            let key = (diag.code.clone(), diag.attribute_path.clone());
            if seen.insert(key, true).is_some() {
                continue;
            }
            emitted += 1;
            let _ = writeln!(
                out,
                "{emitted}. [{} | {} | {}] {}",
                diag.gate,
                diag.code,
                diag.attribute_path,
                truncate_text(&diag.message, 240)
            );
            if let Some(sugg) = diag.suggestion.as_deref().filter(|s| !s.trim().is_empty()) {
                let _ = writeln!(out, "   Fix: {}", truncate_text(sugg, 280));
            }
        }
    }

    // On SEM006_SILENT_NULL, list exact profiled paths + top-level/nested sample keys so models
    // can immediately repair wrong/mis-cased paths even on XML/CSV/ApacheError/KV feeds.
    let has_silent_null = report
        .errors
        .iter()
        .any(|e| e.code.starts_with("SEM006"));
    if has_silent_null {
        let mut keys = Vec::new();
        if let Some(prof) = profile {
            for cluster in &prof.sub_clusters {
                for (path, fp) in &cluster.fields {
                    if fp.non_empty_count > 0 && !keys.iter().any(|k| k == path) {
                        keys.push(path.clone());
                        if keys.len() >= 28 {
                            break;
                        }
                    }
                }
                if keys.len() >= 28 {
                    break;
                }
            }
        }
        if !failing_pairs.is_empty() && keys.len() < 28 {
            for (raw_preview, _) in failing_pairs.iter().take(2) {
                extract_sample_key_paths(raw_preview, &mut keys);
                if keys.len() >= 28 {
                    break;
                }
            }
        }
        if !keys.is_empty() {
            keys.truncate(28);
            let _ = writeln!(out, "ACTUAL SAMPLE KEY PATHS: [{}]", keys.join(", "));
        }
    }

    if !failing_pairs.is_empty() {
        out.push_str("WORST FAILING SAMPLES:\n");
        for (i, (raw_preview, ocsf_preview)) in failing_pairs.iter().take(2).enumerate() {
            let _ = writeln!(
                out,
                "Example {}:\n  raw:  {}\n  ocsf: {}",
                i + 1,
                truncate_text(raw_preview, 240),
                truncate_text(ocsf_preview, 300)
            );
        }
    }

    truncate_text(&out, MAX_COUNTEREXAMPLE_DIFF_CHARS)
}

fn build_missing_time_suggestion(profile: &FeedProfile) -> String {
    let mut date_field: Option<(&str, &[String])> = None;
    let mut time_field: Option<(&str, &[String])> = None;
    let mut ts_candidates: Vec<String> = Vec::new();

    for cluster in &profile.sub_clusters {
        for field in cluster.fields.values() {
            if field.non_empty_count == 0 {
                continue;
            }
            if field.date_only_ratio >= 0.5 && date_field.is_none() {
                date_field = Some((field.path.as_str(), field.path_segments.as_slice()));
            }
            if field.time_only_ratio >= 0.5 && time_field.is_none() {
                time_field = Some((field.path.as_str(), field.path_segments.as_slice()));
            }
            let is_ts_shape = field.rfc3339_ratio >= 0.3
                || field.utc_space_ts_ratio >= 0.3
                || field.epoch_ms_ratio >= 0.3
                || field.epoch_ns_ratio >= 0.3
                || field.epoch_sec_ratio >= 0.3;
            let is_ts_name = matches!(
                field.leaf_name.as_str(),
                "timestamp"
                    | "@timestamp"
                    | "published"
                    | "eventtime"
                    | "event_time"
                    | "contexttimestamp"
                    | "utctime"
                    | "created_at"
                    | "datetime"
                    | "time"
                    | "date"
                    | "ts"
            );
            if (is_ts_shape || is_ts_name) && !ts_candidates.contains(&field.path) {
                ts_candidates.push(field.path.clone());
            }
        }
    }

    if let (Some((dp, dsegs)), Some((tp, tsegs))) = (date_field, time_field) {
        if dp != tp {
            return format!(
                "Split date+time fields detected (`{dp}` + `{tp}`). Bind branch `time` with ParseTimestamp(Concat([Path({dsegs:?}), Path({tsegs:?})], \"T\"))."
            );
        }
    }

    if !ts_candidates.is_empty() {
        ts_candidates.truncate(6);
        return format!(
            "Candidate timestamp fields found in feed: {:?}. Bind branch `time` with ParseTimestamp on one of these exact paths to produce epoch milliseconds > 0.",
            ts_candidates
        );
    }

    "Bind branch `time` with ParseTimestamp on the feed's timestamp field to produce epoch milliseconds > 0."
        .to_string()
}

fn extract_sample_key_paths(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        collect_json_key_paths(&val, "", 0, out);
        return;
    }
    // Lightweight KV extraction (e.g. FortiGate `<189>date=... time=... srcip=...`)
    let body = trimmed
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>').map(|(_, b)| b.trim()))
        .unwrap_or(trimmed);
    for token in body.split_whitespace() {
        if let Some((k, _)) = token.split_once('=') {
            let key = k.trim();
            if !key.is_empty()
                && key.len() <= 48
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                && !out.iter().any(|existing| existing == key)
            {
                out.push(key.to_string());
                if out.len() >= 32 {
                    break;
                }
            }
        }
    }
}

fn collect_json_key_paths(val: &Value, prefix: &str, depth: usize, out: &mut Vec<String>) {
    if depth >= 5 || out.len() >= 32 {
        return;
    }
    if let Value::Object(map) = val {
        for (k, v) in map {
            let next = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            match v {
                Value::Object(child) if !child.is_empty() => {
                    collect_json_key_paths(v, &next, depth + 1, out);
                }
                Value::Array(items) => {
                    let mut expanded_obj = false;
                    let is_kv_arr = items.iter().take(32).any(|it| {
                        it.as_object().is_some_and(|m| {
                            m.len() <= 4
                                && (m.contains_key("@Name")
                                    || m.contains_key("Name")
                                    || m.contains_key("name")
                                    || m.contains_key("key")
                                    || m.contains_key("@Key")
                                    || m.contains_key("Algorithm")
                                    || m.contains_key("algorithm"))
                        })
                    });
                    if is_kv_arr {
                        for item in items.iter().take(32) {
                            if let Value::Object(m) = item {
                                let kf_kv = [
                                    "@Name",
                                    "Name",
                                    "name",
                                    "@Key",
                                    "Key",
                                    "key",
                                    "Algorithm",
                                    "algorithm",
                                ]
                                .iter()
                                .find_map(|kf| {
                                    m.get(*kf)
                                        .and_then(Value::as_str)
                                        .filter(|s| !s.trim().is_empty())
                                        .map(|v| (*kf, v.trim()))
                                });
                                if let Some((kf, kv)) = kf_kv {
                                    expanded_obj = true;
                                    let vf = ["#text", "text", "value", "Value"]
                                        .iter()
                                        .copied()
                                        .find(|f| m.contains_key(*f))
                                        .unwrap_or("#text");
                                    let virt = format!("{next}[{kf}={kv}].{vf}");
                                    if !out.iter().any(|e| e == &virt) && out.len() < 32 {
                                        out.push(virt);
                                    }
                                }
                            }
                        }
                    } else {
                        for (arr_idx, item) in items.iter().take(2).enumerate() {
                            if matches!(item, Value::Object(_)) {
                                expanded_obj = true;
                                collect_json_key_paths(
                                    item,
                                    &format!("{next}.{arr_idx}"),
                                    depth + 1,
                                    out,
                                );
                            }
                        }
                    }
                    if !expanded_obj && !out.iter().any(|e| e == &next) {
                        out.push(next);
                    }
                }
                Value::Null => {}
                _ => {
                    if !out.iter().any(|e| e == &next) {
                        out.push(next);
                    }
                }
            }
            if out.len() >= 32 {
                break;
            }
        }
    }
}

fn collect_top_unmapped_keys(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    max_keys: usize,
) -> Vec<String> {
    use std::collections::HashSet;
    fn gather_op_paths(op: &crate::ir::TransformOp, out: &mut HashSet<String>) {
        use crate::ir::TransformOp;
        match op {
            TransformOp::Path { segments } => {
                out.insert(segments.join(".").to_ascii_lowercase());
            }
            TransformOp::Coalesce { paths } => {
                for p in paths {
                    out.insert(p.join(".").to_ascii_lowercase());
                }
            }
            TransformOp::KvArrayLookup {
                array_path,
                key_field,
                key_value,
                value_field,
            } => {
                let arr = array_path.join(".");
                out.insert(arr.to_ascii_lowercase());
                out.insert(format!("{arr}[{key_field}={key_value}].{value_field}").to_ascii_lowercase());
            }
            TransformOp::Concat { parts, .. } => {
                for p in parts {
                    gather_op_paths(p, out);
                }
            }
            TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
                for v in fields.values() {
                    gather_op_paths(v, out);
                }
            }
            TransformOp::Lowercase { input }
            | TransformOp::Uppercase { input }
            | TransformOp::ToInt { input }
            | TransformOp::ToFloat { input }
            | TransformOp::ToBool { input }
            | TransformOp::ToString { input }
            | TransformOp::WrapArray { input }
            | TransformOp::SplitHostPort { input, .. }
            | TransformOp::SplitIndex { input, .. }
            | TransformOp::Basename { input }
            | TransformOp::RegexExtract { input, .. }
            | TransformOp::IpGuard { input }
            | TransformOp::HostnameGuard { input }
            | TransformOp::KvHashExtract { input, .. }
            | TransformOp::HashEntryArray { input, .. }
            | TransformOp::EnumMap { input, .. }
            | TransformOp::ParseTimestamp { input, .. } => gather_op_paths(input, out),
            TransformOp::Constant { .. } => {}
        }
    }

    let mut bound = HashSet::new();
    for b in &ir.router.branches {
        if let Some(t) = &b.time {
            gather_op_paths(t, &mut bound);
        }
        for bind in &b.bindings {
            gather_op_paths(&bind.transform, &mut bound);
        }
    }

    let mut counts: BTreeMap<String, (u8, usize, Option<&'static str>)> = BTreeMap::new();
    for cluster in &profile.sub_clusters {
        for field in cluster.fields.values() {
            if field.non_empty_count == 0 {
                continue;
            }
            let norm = field.path.to_ascii_lowercase();
            if bound.contains(&norm) {
                continue;
            }
            let is_boilerplate = norm.starts_with("debugcontext.")
                || norm.starts_with("transaction.")
                || norm.starts_with("request.ipchain.")
                || norm.starts_with("securitycontext.")
                || norm.contains("postalcode")
                || norm.contains("dthash");
            let shape_tag = if field.ip_ratio >= 0.5 {
                Some("ip")
            } else if field.ip_port_ratio >= 0.5 {
                Some("ip_port")
            } else if field.url_ratio >= 0.5 || field.url_path_ratio >= 0.5 {
                Some("url")
            } else if field.http_method_ratio >= 0.5 {
                Some("http_method")
            } else if field.http_status_ratio >= 0.5 {
                Some("http_status")
            } else if field.email_ratio >= 0.5 {
                Some("email")
            } else if field.domain_user_ratio >= 0.5 {
                Some("user")
            } else if field.sha256_ratio >= 0.5 || field.kv_hash_ratio >= 0.5 {
                Some("hash")
            } else if field.win_path_ratio >= 0.5 || field.file_path_ratio >= 0.5 {
                Some("path")
            } else if field.dns_qtype_ratio >= 0.5 {
                Some("dns_qtype")
            } else if field.proto_ratio >= 0.5 {
                Some("proto")
            } else if field.outcome_ratio >= 0.5 {
                Some("outcome")
            } else if field.domain_ratio >= 0.5 {
                Some("domain")
            } else if field.port_ratio >= 0.5
                && matches!(
                    field.leaf_name.as_str(),
                    "port" | "src_port" | "dst_port" | "dest_port" | "srcport" | "dstport" | "client_port"
                )
            {
                Some("port")
            } else {
                None
            };
            let is_high_signal_leaf = matches!(
                field.leaf_name.as_str(),
                "ip" | "srcip" | "dstip" | "src_ip" | "dst_ip" | "dest_ip" | "client_ip"
                    | "ipaddress" | "host" | "hostname" | "computer" | "computername" | "devname"
                    | "user" | "username" | "targetusername" | "actor" | "operator" | "email"
                    | "process" | "comm" | "exe" | "image" | "cmd" | "command" | "commandline"
                    | "file" | "filename" | "filepath" | "path" | "uri" | "url" | "method"
                    | "status" | "status_code" | "action" | "operation" | "eventname" | "query"
                    | "qname" | "region" | "account_id" | "severity" | "level" | "message" | "msg"
            );
            let priority = if is_boilerplate {
                0u8
            } else if shape_tag.is_some() || is_high_signal_leaf {
                2u8
            } else {
                1u8
            };
            let entry = counts
                .entry(field.path.clone())
                .or_insert((priority, 0, shape_tag));
            entry.0 = entry.0.max(priority);
            entry.1 += field.non_empty_count;
            if entry.2.is_none() {
                entry.2 = shape_tag;
            }
        }
    }
    let mut ranked: Vec<(String, u8, usize, Option<&'static str>)> = counts
        .into_iter()
        .map(|(k, (p, c, tag))| (k, p, c, tag))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)).then_with(|| a.0.cmp(&b.0)));
    ranked
        .into_iter()
        .take(max_keys)
        .map(|(k, _, _, tag)| match tag {
            Some(t) => format!("{k}[{t}]"),
            None => k,
        })
        .collect()
}

fn suggest_profile_candidates_for_required_attr(
    profile: &FeedProfile,
    attribute_path: &str,
) -> String {
    let root = attribute_path.split('.').next().unwrap_or(attribute_path);
    let mut candidates: Vec<String> = Vec::new();
    for cluster in &profile.sub_clusters {
        for field in cluster.fields.values() {
            if field.non_empty_count == 0 {
                continue;
            }
            let leaf = field.leaf_name.as_str();
            let matches = match root {
                "src_endpoint" | "dst_endpoint" => {
                    field.ip_ratio >= 0.3
                        || field.ip_port_ratio >= 0.3
                        || matches!(
                            leaf,
                            "ip" | "src_ip" | "srcip" | "dst_ip" | "dstip" | "dest_ip"
                                | "client_ip" | "client" | "ip_address" | "ipaddress"
                                | "calleripaddress" | "callerip" | "host" | "hostname"
                                | "remote_addr" | "domain"
                        )
                }
                "device" => {
                    field.ip_ratio >= 0.3
                        || matches!(
                            leaf,
                            "host" | "hostname" | "computer" | "computername" | "devname"
                                | "devid" | "device" | "device_name" | "hostidentifier"
                                | "machine" | "node" | "server"
                        )
                }
                "actor" | "user" => {
                    field.email_ratio >= 0.3
                        || field.domain_user_ratio >= 0.3
                        || matches!(
                            leaf,
                            "user" | "username" | "user_name" | "targetusername" | "actor"
                                | "operator" | "caller" | "principal" | "email" | "uid"
                                | "auid" | "euid" | "account" | "alternateid" | "display_name"
                                | "displayname" | "name"
                        )
                }
                "process" => {
                    field.win_path_ratio >= 0.3
                        || field.file_path_ratio >= 0.3
                        || matches!(
                            leaf,
                            "process" | "process_name" | "comm" | "exe" | "image" | "pid"
                                | "ppid" | "cmd" | "command" | "commandline" | "proctitle"
                                | "syscall"
                        )
                }
                "finding" | "finding_info" => matches!(
                    leaf,
                    "id" | "uid" | "uuid" | "unique_id" | "alert_id" | "alertid"
                        | "finding_id" | "rule_id" | "signature_id" | "title" | "msg"
                        | "message" | "name" | "type"
                ),
                "api" => matches!(
                    leaf,
                    "action" | "operation" | "operationname" | "eventname" | "event_type"
                        | "eventtype" | "method" | "methodname" | "verb" | "api" | "service"
                ),
                "file" => {
                    field.win_path_ratio >= 0.3
                        || field.file_path_ratio >= 0.3
                        || matches!(
                            leaf,
                            "file" | "filename" | "filepath" | "path" | "targetfilename" | "name"
                        )
                }
                "query" => {
                    field.domain_ratio >= 0.3
                        || matches!(leaf, "query" | "qname" | "queryname" | "rrname" | "domain")
                }
                _ => false,
            };
            if matches && !candidates.contains(&field.path) {
                candidates.push(field.path.clone());
                if candidates.len() >= 6 {
                    break;
                }
            }
        }
        if candidates.len() >= 6 {
            break;
        }
    }
    if !candidates.is_empty() {
        format!("Candidate profiled paths: [{}].", candidates.join(", "))
    } else if has_structured_fields(profile) {
        format!(
            "No obvious `{attribute_path}` field profiled — use a valid Constant/fallback or switch to a better-matching OCSF class."
        )
    } else {
        String::new()
    }
}

fn profile_has_timestamp(profile: &FeedProfile) -> bool {
    profile.sub_clusters.iter().any(|c| {
        let has_single = c.fields.values().any(|f| {
            f.rfc3339_ratio >= 0.5
                || f.utc_space_ts_ratio >= 0.5
                || f.epoch_ms_ratio >= 0.5
                || f.epoch_ns_ratio >= 0.5
                || f.epoch_sec_ratio >= 0.5
        });
        let has_split = c.fields.values().any(|f| f.date_only_ratio >= 0.5)
            && c.fields.values().any(|f| f.time_only_ratio >= 0.5);
        has_single || has_split
    })
}

fn feed_has_timestamp(profile: &FeedProfile, ir: &OcsfParserIr) -> bool {
    if ir.router.branches.iter().any(|b| b.time.is_some()) {
        return true;
    }
    profile_has_timestamp(profile)
}

/// Detect when a parser bound `branch.time` to a dead/hallucinated source path (absent across
/// profiled feed fields, parsed raw samples, and non-base outputs' `unmapped` objects) so
/// absent-field fallback cannot mask a wrong timestamp path on a feed that genuinely contains
/// timestamps.
fn has_dead_timestamp_path(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    samples: &[String],
    outputs: &[Value],
) -> bool {
    let mut time_source_paths: Vec<Vec<String>> = Vec::new();
    let mut has_constant_time = false;
    for b in &ir.router.branches {
        if let Some(t) = &b.time {
            let paths = t.all_source_paths();
            if paths.is_empty() {
                has_constant_time = true;
            } else {
                time_source_paths.extend(paths);
            }
        }
        for bind in &b.bindings {
            if bind.target_path == "time" {
                let paths = bind.transform.all_source_paths();
                if paths.is_empty() {
                    has_constant_time = true;
                } else {
                    time_source_paths.extend(paths);
                }
            }
        }
    }
    if time_source_paths.is_empty() || has_constant_time {
        return false;
    }

    let has_non_base_output = outputs
        .iter()
        .any(|out| extract_u32(out, "class_uid") != Some(0) && out.get("_runtime_error").is_none());
    if !has_non_base_output {
        return false;
    }

    // 1. Check profiled feed fields (authoritative even after consumed `time` paths are stripped
    // from `.unmapped`!).
    let mut has_profile_fields = false;
    for cluster in &profile.sub_clusters {
        if !cluster.fields.is_empty() {
            has_profile_fields = true;
        }
        for field in cluster.fields.values() {
            if field.non_empty_count == 0 {
                continue;
            }
            for segs in &time_source_paths {
                let dotted = segs.join(".");
                if field.path_segments == *segs
                    || field.path == dotted
                    || (segs.len() == 1 && field.path == segs[0])
                {
                    return false;
                }
            }
        }
    }

    // Syslog prefix timestamp `_syslog_ts` is injected by framing whenever envelope == SyslogPrefix.
    if profile.envelope == crate::types::EnvelopeKind::SyslogPrefix
        && time_source_paths
            .iter()
            .any(|s| s.len() == 1 && s[0] == "_syslog_ts")
    {
        return false;
    }

    // 2. Check parsed JSON raw samples / unwrapped samples directly.
    let mut checked_raw_json = false;
    for raw in profile.unwrapped_samples.iter().chain(samples.iter()) {
        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
            if parsed.is_object() {
                checked_raw_json = true;
                for segs in &time_source_paths {
                    if unmapped_has_non_empty_segments(&parsed, segs) {
                        return false;
                    }
                }
            }
        }
    }

    // 3. Fallback: check non-base outputs' `unmapped` objects (covers non-JSON hand-written VRL).
    let mut checked_non_base_with_unmapped = 0usize;
    for out in outputs {
        if extract_u32(out, "class_uid") == Some(0) || out.get("_runtime_error").is_some() {
            continue;
        }
        let Some(unmapped) = out
            .get("unmapped")
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        else {
            continue;
        };
        checked_non_base_with_unmapped += 1;
        for segs in &time_source_paths {
            if unmapped_has_non_empty_segments(unmapped, segs) {
                return false;
            }
        }
    }
    has_profile_fields || checked_raw_json || checked_non_base_with_unmapped > 0
}

fn unmapped_has_non_empty_segments(val: &Value, segments: &[String]) -> bool {
    let is_present = |v: &Value| match v {
        Value::Null => false,
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && t != "-"
        }
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Number(_) | Value::Bool(_) => true,
    };

    let mut cur = val;
    let mut nested_found = true;
    for seg in segments {
        cur = match cur {
            Value::Object(map) => match map.get(seg.as_str()) {
                Some(next) => next,
                None => {
                    nested_found = false;
                    break;
                }
            },
            Value::Array(items) => match seg.parse::<usize>().ok().and_then(|i| items.get(i)) {
                Some(next) => next,
                None => {
                    nested_found = false;
                    break;
                }
            },
            _ => {
                nested_found = false;
                break;
            }
        };
    }
    if nested_found && is_present(cur) {
        return true;
    }
    // Match `vrl_compiler.rs` forgiving dotted-key lookup (e.g. flat `"a.b"` keys).
    if segments.len() > 1 {
        let dotted = segments.join(".");
        if let Some(flat) = val.as_object().and_then(|m| m.get(dotted.as_str())) {
            return is_present(flat);
        }
    }
    false
}

fn has_structured_fields(profile: &FeedProfile) -> bool {
    profile.sub_clusters.iter().any(|c| !c.fields.is_empty())
        || (!matches!(profile.format, DetectedFormat::UnstructuredText) && profile.total_samples > 0)
}

/// Detect whether raw samples contain extractable security telemetry tokens (IPv4/IPv6,
/// timestamps, HTTP methods/URIs, key=value pairs, structured CSV, syslog PRI, JSON, or XML)
/// so Gate 5 rejects 100%-`Base Event` vacuum passes while preserving genuine noise-only fallback.
fn samples_contain_security_telemetry(samples: &[String]) -> bool {
    use regex::Regex;
    use std::net::IpAddr;

    static RE_IPV4: OnceLock<Regex> = OnceLock::new();
    static RE_IPV6: OnceLock<Regex> = OnceLock::new();
    static RE_TS: OnceLock<Regex> = OnceLock::new();
    static RE_HTTP: OnceLock<Regex> = OnceLock::new();
    static RE_KV: OnceLock<Regex> = OnceLock::new();
    static RE_SYSLOG_PRI: OnceLock<Regex> = OnceLock::new();

    let re_ipv4 = RE_IPV4.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
            .expect("valid ipv4 regex")
    });
    let re_ipv6 = RE_IPV6.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b").expect("valid ipv6 regex")
    });
    let re_ts = RE_TS.get_or_init(|| {
        Regex::new(concat!(
            r"(?:\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}",
            r"|\[\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2}",
            r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        ))
        .expect("valid timestamp regex")
    });
    let re_http = RE_HTTP.get_or_init(|| {
        Regex::new(r#"(?:\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?:/|https?://)|HTTP/[12](?:\.\d)?\b)"#)
            .expect("valid http regex")
    });
    let re_kv = RE_KV.get_or_init(|| {
        Regex::new(r#"\b[A-Za-z_][A-Za-z0-9_.-]{1,32}=(?:[^\s"']+|"[^"]*")"#)
            .expect("valid kv regex")
    });
    let re_syslog_pri = RE_SYSLOG_PRI
        .get_or_init(|| Regex::new(r"^<\d{1,3}>").expect("valid syslog pri regex"));

    let mut non_empty = 0usize;
    let mut telemetry_hits = 0usize;

    for raw in samples {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty += 1;

        let has_json_obj = trimmed.starts_with('{')
            && serde_json::from_str::<Value>(trimmed).is_ok_and(|v| v.is_object());
        let has_xml_elem = trimmed.starts_with('<')
            && !trimmed.starts_with("<<")
            && trimmed.ends_with('>')
            && trimmed.len() >= 10
            && trimmed.contains("</");
        let has_csv_telemetry = trimmed.bytes().filter(|&b| b == b',').count() >= 4 && {
            let mut data_cells = 0usize;
            for cell in trimmed.split(',').take(32) {
                let c = cell.trim().trim_matches('"');
                if c.parse::<IpAddr>().is_ok()
                    || c.parse::<f64>().is_ok()
                    || re_ts.is_match(c)
                {
                    data_cells += 1;
                    if data_cells >= 2 {
                        break;
                    }
                }
            }
            data_cells >= 2
        };

        let has_tokens = has_json_obj
            || has_xml_elem
            || re_ipv4.is_match(trimmed)
            || re_ipv6.is_match(trimmed)
            || re_ts.is_match(trimmed)
            || re_http.is_match(trimmed)
            || re_syslog_pri.is_match(trimmed)
            || re_kv.find_iter(trimmed).take(2).count() >= 2
            || has_csv_telemetry;

        if has_tokens {
            telemetry_hits += 1;
        }
    }

    if non_empty == 0 {
        return false;
    }
    telemetry_hits > 0 && (telemetry_hits * 5 >= non_empty || non_empty <= 3)
}

fn extract_u32(val: &Value, key: &str) -> Option<u32> {
    val.get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok())))
        .and_then(|n| u32::try_from(n).ok())
}

/// Fields that define a class (any one path of each group must be populated). Round 3 #5.
const CLASS_KEY_FIELDS: &[(u32, &str, &[&[&str]])] = &[
    (3002, "Authentication", &[&["user.name", "user.uid", "user.email_addr"]]),
    (3003, "Authorize Session", &[&["user.name", "user.uid", "user.email_addr"]]),
    (4001, "Network Activity", &[&["src_endpoint.ip", "dst_endpoint.ip"]]),
    (
        4002,
        "HTTP Activity",
        &[&[
            "http_request.http_method",
            "http_request.url.url_string",
            "http_request.url.path",
            "http_request.url.hostname",
        ]],
    ),
    (4003, "DNS Activity", &[&["query.hostname"]]),
    (
        1007,
        "Process Activity",
        &[&["process.name", "process.cmd_line", "process.command_line", "process.file.path", "process.file.name"]],
    ),
    (1001, "File System Activity", &[&["file.name", "file.path"]]),
    (6003, "API Activity", &[&["api.operation"]]),
    (2004, "Detection Finding", &[&["finding_info.title", "finding_info.uid"]]),
    // Round 3 a6 (Wave 6B): classes a wrong parser can move to when only the hand-listed ones
    // had key fields (sshd logons as 3005 / 4007 passed every gate).
    (3004, "Entity Management", &[&["entity.name", "entity.uid"]]),
    (
        3005,
        "User Access Management",
        &[&["privileges", "resource.name", "resource.uid", "resources"]],
    ),
    (3006, "Group Management", &[&["group.name", "group.uid"]]),
    (4007, "Network File Activity", &[&["file.name", "file.path"]]),
    (4010, "Network File Activity (legacy)", &[&["file.name", "file.path"]]),
    (6001, "Web Resources Activity", &[&["web_resources"]]),
    (1005, "Module Activity", &[&["module.file.name", "module.file.path", "module.load_type"]]),
];

/// Identity classes: share of events (of that class) that must name the account. A feed mixes
/// event types (connection lines without a user), but a class most of whose events have no
/// user is the wrong class (firewall drops filed as logons). Measured on the 120-feed corpus:
/// correct parsers go down to 25%, the wrong one at 14% (Wave 6B).
const IDENTITY_KEY_FIELD_MIN_SHARE: f64 = 0.2;

/// Values that say "nothing" rather than carry a source value. A key field holding one of these
/// does not prove the class. (A real account can be called `user`; a constant `user.name` is
/// caught by [`constant_only_paths`] instead.)
fn is_placeholder_literal(t: &str) -> bool {
    matches!(
        t.trim().to_ascii_lowercase().as_str(),
        "null" | "nil" | "none" | "undefined" | "n/a" | "na" | "unknown" | "empty" | "(null)"
            | "<null>" | "-" | "?"
    )
}

/// A class's key-field group must be populated by at least one of its events (feeds mix event
/// types; a sshd feed has connection lines without a user). A class whose defining fields no
/// event carries is the wrong class.
const CLASS_KEY_FIELD_MIN_EVENTS: usize = 1;
/// Share of non-Base events that must carry a positive `time`.
const NON_BASE_TIME_MIN_SHARE: f64 = 0.9;

fn lookup_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn meaningfully_populated(path: &str, val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => {
            let t = s.trim();
            // A compiler fallback placeholder for a required attribute is not a source value.
            !t.is_empty()
                && t != "-"
                && !t.eq_ignore_ascii_case("unknown")
                && !crate::vrl_compiler::is_compiler_placeholder_str(t)
        }
        Value::Number(n) => path != "time" || n.as_f64().is_some_and(|v| v > 0.0),
        Value::Bool(_) => true,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// True when a `TransformOp` yields only hard-coded constant values (including wrapped constants
/// such as `Lowercase(Constant)` or an `Object` whose fields are all constant — Carbon-10 P0-2).
fn transform_is_effectively_constant(op: &crate::ir::TransformOp) -> bool {
    use crate::ir::TransformOp;
    match op {
        TransformOp::Constant { .. } => true,
        TransformOp::ToString { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::Basename { input }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::HashEntryArray { input, .. }
        | TransformOp::EnumMap { input, .. } => transform_is_effectively_constant(input),
        TransformOp::Concat { parts, .. } => {
            !parts.is_empty() && parts.iter().all(transform_is_effectively_constant)
        }
        TransformOp::Object { fields } => {
            !fields.is_empty() && fields.values().all(transform_is_effectively_constant)
        }
        _ => false,
    }
}

/// Key paths of `class_uid` that the IR fills only with constants (every binding to the path in
/// the class's branches is effectively constant). A constant is not a source value: it cannot show
/// the class is right.
fn constant_only_paths(ir: &OcsfParserIr, class_uid: u32) -> std::collections::BTreeSet<String> {
    let mut constant = std::collections::BTreeSet::new();
    let mut sourced = std::collections::BTreeSet::new();
    for b in ir.router.branches.iter().filter(|b| b.class_uid == class_uid) {
        for fb in &b.bindings {
            if transform_is_effectively_constant(&fb.transform) {
                constant.insert(fb.target_path.clone());
            } else {
                sourced.insert(fb.target_path.clone());
            }
        }
    }
    constant.retain(|p| !sourced.contains(p));
    constant
}

fn class_key_field_diagnostics_for(outputs: &[Value], ir: Option<&OcsfParserIr>) -> Vec<Diagnostic> {
    let mut by_class: BTreeMap<u32, Vec<&Value>> = BTreeMap::new();
    for out in outputs {
        if out.get("_runtime_error").is_some() {
            continue;
        }
        if let Some(uid) = extract_u32(out, "class_uid").filter(|&u| u != 0) {
            by_class.entry(uid).or_default().push(out);
        }
    }
    let mut diags = Vec::new();
    let non_base: usize = by_class.values().map(Vec::len).sum();
    if non_base > 0 {
        let timed = by_class
            .values()
            .flatten()
            .filter(|o| lookup_dot_path(o, "time").is_some_and(|v| meaningfully_populated("time", v)))
            .count();
        if (timed as f64) < NON_BASE_TIME_MIN_SHARE * non_base as f64 {
            diags.push(Diagnostic {
                gate: "gate5_coverage".to_string(),
                code: "CLASS_KEY_FIELD_MISSING".to_string(),
                attribute_path: "time".to_string(),
                message: format!(
                    "only {timed}/{non_base} non-Base events have a positive `time`; map the event timestamp"
                ),
                suggestion: Some("Bind `time` from the source event timestamp field.".to_string()),
            });
        }
    }
    for (uid, events) in &by_class {
        let Some((_, name, groups)) = CLASS_KEY_FIELDS.iter().find(|(u, _, _)| u == uid) else {
            continue;
        };
        let constant = ir.map(|ir| constant_only_paths(ir, *uid)).unwrap_or_default();
        for group in groups.iter() {
            let hit = events
                .iter()
                .filter(|o| {
                    group.iter().filter(|p| !constant.contains(**p)).any(|p| {
                        lookup_dot_path(o, p).is_some_and(|v| {
                            meaningfully_populated(p, v)
                                && !v.as_str().is_some_and(is_placeholder_literal)
                        })
                    })
                })
                .count();
            let identity = matches!(*uid, 3002 | 3003);
            let share_short = identity
                && (hit as f64) < IDENTITY_KEY_FIELD_MIN_SHARE * events.len() as f64;
            if hit < CLASS_KEY_FIELD_MIN_EVENTS || share_short {
                diags.push(Diagnostic {
                    gate: "gate5_coverage".to_string(),
                    code: "CLASS_KEY_FIELD_MISSING".to_string(),
                    attribute_path: group.join("|"),
                    message: format!(
                        "{name} ({uid}) events must populate {}: {hit}/{} do; the class is likely wrong or the field is unmapped",
                        group.join(" or "),
                        events.len()
                    ),
                    suggestion: Some(format!(
                        "Map {} from the source, or choose a class whose defining fields the source carries.",
                        group.join(" / ")
                    )),
                });
            }
        }
    }
    diags
}

fn ipv4_regex() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").expect("ipv4"))
}

/// An IPv4 literal given as a field VALUE: `key=IP`, `"key":"IP"` (also JSON-escaped inside a
/// string), `<Data Name="k">IP</Data>`, or the host slot of a syslog header. Not an IP inside
/// free text, a URL or an array, which a correct parser may leave in the message.
fn structured_ip_regex() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| {
        let ip = r"\d{1,3}(?:\.\d{1,3}){3}";
        regex::Regex::new(&format!(
            r#"(?:[A-Za-z_][\w.-]*=(?:::ffff:)?{ip}\b|\\?"[A-Za-z_][\w.-]*\\?"\s*:\s*\\?"(?:::ffff:)?{ip}\\?"|<Data Name=\\?["']\w+\\?["']>{ip}<|^(?:<\d{{1,3}}>)?(?:[A-Z][a-z]{{2}}\s+\d{{1,2}}\s\d{{2}}:\d{{2}}:\d{{2}}|\d{{4}}-\d{{2}}-\d{{2}}T[\d:.]+(?:Z|[+-]\d{{2}}:?\d{{2}})?)\s{ip}\s)"#
        ))
        .expect("structured ip")
    })
}

/// Distinct IPv4 literals standing alone in `raw` (not part of a URL, path, version string or
/// `user@host`).
fn bare_ipv4s(raw: &str) -> std::collections::BTreeSet<&str> {
    let mut out = std::collections::BTreeSet::new();
    for m in ipv4_regex().find_iter(raw) {
        if m.as_str().parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let prev = raw[..m.start()].chars().next_back();
        let next = raw[m.end()..].chars().next();
        let bad_prev = prev.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '@' | '-'));
        let bad_next = next.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'));
        if !bad_prev && !bad_next {
            out.insert(m.as_str());
        }
    }
    out
}

/// Whether `out` maps any IP address outside `unmapped` / `raw_data` / `message`.
fn output_maps_an_ip(out: &Value) -> bool {
    fn walk(v: &Value, top: Option<&str>) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, c)| {
                let t = top.unwrap_or(k.as_str());
                !matches!(t, "unmapped" | "raw_data" | "message") && walk(c, Some(t))
            }),
            Value::Array(a) => a.iter().any(|c| walk(c, top)),
            Value::String(s) => s
                .trim()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_unspecified()),
            _ => false,
        }
    }
    walk(out, None)
}

const HTTP_METHOD_ACTIVITIES: &[&str] =
    &["connect", "delete", "get", "head", "options", "post", "put", "trace", "patch"];

/// Classes whose activity IS the event (an account created, a privilege assigned): the raw
/// text must say so. Round 3 a6: sshd logons filed as Account Change passed every gate.
const CHANGE_ACTIVITY_CLASSES: &[u32] = &[3001, 3005, 3006];

fn word_in(haystack_lower: &str, word_lower: &str) -> bool {
    haystack_lower.match_indices(word_lower).any(|(i, _)| {
        let before = haystack_lower[..i].chars().next_back();
        let after = haystack_lower[i + word_lower.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// Deterministic raw-vs-output checks (Round 3 a6, Wave 6B). No ground truth needed; each was
/// measured on the 120-feed corpus to reject no correct parser.
fn raw_evidence_diagnostics(samples: &[String], outputs: &[Value]) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let pairs: Vec<(&str, &Value, u32)> = samples
        .iter()
        .zip(outputs)
        .filter(|(_, o)| o.get("_runtime_error").is_none())
        .filter_map(|(s, o)| {
            extract_u32(o, "class_uid").filter(|&u| u != 0).map(|u| (s.as_str(), o, u))
        })
        .collect();
    if pairs.is_empty() {
        return diags;
    }
    let mk = |code: &str, path: &str, message: String, suggestion: &str| Diagnostic {
        gate: "gate5_coverage".to_string(),
        code: code.to_string(),
        attribute_path: path.to_string(),
        message,
        suggestion: Some(suggestion.to_string()),
    };

    // (a) The source gives an IP address as a field value, and no event maps any IP.
    let structured = pairs
        .iter()
        .filter(|(s, _, _)| {
            structured_ip_regex().find_iter(s).any(|m| {
                ipv4_regex()
                    .find(m.as_str())
                    .is_some_and(|ip| ip.as_str().parse::<std::net::Ipv4Addr>().is_ok())
            })
        })
        .count();
    if structured > 0 && !pairs.iter().any(|(_, o, _)| output_maps_an_ip(o)) {
        diags.push(mk(
            "RAW_IP_UNMAPPED",
            "src_endpoint.ip|dst_endpoint.ip|device.ip",
            format!("{structured} sample(s) carry an IP address as a field value, but no event maps an IP"),
            "Map the source / destination / reporting device IP.",
        ));
    }

    let mut classes: Vec<u32> = pairs.iter().map(|p| p.2).collect();
    classes.sort_unstable();
    classes.dedup();
    for uid in classes {
        let ev: Vec<&(&str, &Value, u32)> = pairs.iter().filter(|p| p.2 == uid).collect();
        // (a') Most of this class's lines name two or more addresses, and the class maps none.
        let multi_ip = ev.iter().filter(|(s, _, _)| bare_ipv4s(s).len() >= 2).count();
        if 2 * multi_ip >= ev.len() && !ev.iter().any(|(_, o, _)| output_maps_an_ip(o)) {
            diags.push(mk(
                "RAW_IP_UNMAPPED",
                "src_endpoint.ip|dst_endpoint.ip",
                format!("{multi_ip}/{} class {uid} samples name two or more IP addresses, but none is mapped; the class is likely wrong", ev.len()),
                "Map the endpoints, or choose a class that carries them (Network Activity).",
            ));
        }
        // (c) HTTP Activity whose activity is a method the raw line never names, with no method
        // mapped: the method is invented.
        if uid == 4002 {
            let invented = ev
                .iter()
                .filter(|(s, o, _)| {
                    let Some(name) = o.get("activity_name").and_then(Value::as_str) else {
                        return false;
                    };
                    let n = name.to_ascii_lowercase();
                    HTTP_METHOD_ACTIVITIES.contains(&n.as_str())
                        && !word_in(&s.to_ascii_lowercase(), &n)
                        && !lookup_dot_path(o, "http_request.http_method")
                            .is_some_and(|v| meaningfully_populated("http_request.http_method", v))
                })
                .count();
            if invented >= 2 && 2 * invented > ev.len() {
                diags.push(mk(
                    "HTTP_METHOD_UNSUPPORTED",
                    "activity_id|http_request.http_method",
                    format!("{invented}/{} HTTP Activity events claim a method the raw line never names", ev.len()),
                    "Derive activity_id from the source's method, or use Unknown / Other when the source has none.",
                ));
            }
        }
        // (d) Change classes: the activity named must appear in the raw text.
        if CHANGE_ACTIVITY_CLASSES.contains(&uid) {
            let named: Vec<(&str, String)> = ev
                .iter()
                .filter(|(_, o, _)| !matches!(extract_u32(o, "activity_id"), None | Some(0) | Some(99)))
                .filter_map(|(s, o, _)| {
                    o.get("activity_name").and_then(Value::as_str).map(|n| (*s, n.to_ascii_lowercase()))
                })
                .collect();
            let supported = named
                .iter()
                .filter(|(s, name)| {
                    let raw = s.to_ascii_lowercase();
                    name.split(|c: char| !c.is_ascii_alphanumeric())
                        .filter(|w| w.len() >= 3)
                        .all(|w| raw.contains(&w[..w.len().min(5)]))
                })
                .count();
            if !named.is_empty() && 2 * supported < named.len() {
                diags.push(mk(
                    "CLASS_ACTIVITY_UNSUPPORTED",
                    "activity_id",
                    format!("{supported}/{} class {uid} events name their activity in the raw text; the class is likely wrong", named.len()),
                    "Choose the class the source events describe (a logon is Authentication).",
                ));
            }
        }
    }
    diags
}

/// `Some(diagnostic)` naming the conditional router branches that no sample exercises.
fn unexercised_branch_diagnostic(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    samples: &[String],
) -> Option<Diagnostic> {
    unexercised_branch_diagnostic_exempting(ir, contract, samples, |_| false)
}

/// Drift repair (round 3 #5): branches whose routing is carried over from the already-verified
/// prior IR are trusted; only branches with new routing must be taken by the drift
/// samples. Rewrites the branch diagnostic and the verdict of `report` accordingly.
pub(crate) fn exempt_inherited_branches(
    report: &mut VerificationReport,
    ir: &OcsfParserIr,
    prior: &OcsfParserIr,
    contract: &OcsfContract,
    samples: &[String],
) {
    if !report.errors.iter().any(|d| d.code == "IR_BRANCH_UNEXERCISED") {
        return;
    }
    report.errors.retain(|d| d.code != "IR_BRANCH_UNEXERCISED");
    if let Some(diag) =
        unexercised_branch_diagnostic_exempting(ir, contract, samples, |b| routing_inherited(b, ir, prior))
    {
        report.errors.push(diag);
    }
    report.gate4_linter_ok = !report.errors.iter().any(|d| d.gate == "gate4_linter");
    report.passed = report.gate1_compile_ok
        && report.gate2_runtime_ok
        && report.gate3_contract_ok
        && report.gate4_linter_ok
        && report.gate5_coverage_ok
        && report.errors.is_empty();
}

fn unexercised_branch_diagnostic_exempting(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    samples: &[String],
    exempt: impl Fn(&crate::ir::BranchSpec) -> bool,
) -> Option<Diagnostic> {
    let (conditional, dead_idx) = match branch_coverage(ir, contract, samples, exempt) {
        BranchCoverage::Nothing => return None,
        BranchCoverage::Checked { conditional, dead } => (conditional, dead),
        // Round 3 a6 (Wave 6B): the coverage build is part of the gate; when it cannot run the
        // gate fails closed instead of passing unchecked branches.
        BranchCoverage::MarkerBuildFailed(err) => {
            return Some(Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "IR_BRANCH_COVERAGE_UNVERIFIED".to_string(),
                attribute_path: "$router.branches".to_string(),
                message: format!(
                    "branch coverage could not be measured (the branch-marker build failed: {}); refusing to pass unchecked branches",
                    truncate_text(&err, 300)
                ),
                suggestion: Some("Simplify the router so every branch compiles on its own.".to_string()),
            });
        }
    };
    let dead: Vec<String> = dead_idx
        .iter()
        .map(|&i| {
            let b = &ir.router.branches[i];
            format!("{} ({} {})", b.name, b.class_name, b.class_uid)
        })
        .collect();
    if dead.is_empty() {
        return None;
    }
    Some(Diagnostic {
        gate: "gate4_linter".to_string(),
        code: "IR_BRANCH_UNEXERCISED".to_string(),
        attribute_path: "$router.branches".to_string(),
        message: format!(
            "{} of {} conditional branches are taken by no sample: {}",
            dead.len(),
            conditional,
            truncate_text(&dead.join(", "), 400)
        ),
        suggestion: Some(
            "Remove branches the samples never reach, or add samples that exercise them.".to_string(),
        ),
    })
}

/// A drift-repair branch inherited from the already-verified prior IR: identical routing
/// (discriminator, match values and conditions). The name alone is not enough (Round 3 a6): a
/// reused branch name with new routing is new behavior the drift samples must exercise. A v1
/// branch the merge widened is still taken by the v1 goldens in the repair samples.
pub(crate) fn routing_inherited(
    b: &crate::ir::BranchSpec,
    ir: &OcsfParserIr,
    prior: &OcsfParserIr,
) -> bool {
    // Carbon-10 P1-1: only exempt an inherited branch when BOTH routing AND behavior (`class_uid`,
    // `activity`, `time`, `status`, `bindings`, and parser `framing`) are unchanged from the
    // already-verified prior IR; any modified branch body MUST be exercised by the repair samples.
    ir.framing == prior.framing
        && prior.router.branches.iter().any(|p| {
            ir.router.discriminator_path == prior.router.discriminator_path
                && p.match_values == b.match_values
                && p.match_conditions == b.match_conditions
                && p.class_uid == b.class_uid
                && p.activity == b.activity
                && p.time == b.time
                && p.status == b.status
                && p.bindings == b.bindings
        })
}

/// Result of measuring which conditional branches the samples take.
pub(crate) enum BranchCoverage {
    /// No conditional branch to check (or no sample).
    Nothing,
    /// `conditional` branches checked; `dead` are the indices no sample takes.
    Checked { conditional: usize, dead: Vec<usize> },
    /// The branch-marker build did not compile: coverage is unknown.
    MarkerBuildFailed(String),
}

/// `(number of conditional branches checked, indices of those no sample takes)`; `None` when
/// there is nothing to check or coverage could not be measured (callers that act on dead
/// branches, such as drift-repair pruning, then do nothing).
pub(crate) fn unexercised_branch_indices(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    samples: &[String],
    exempt: impl Fn(&crate::ir::BranchSpec) -> bool,
) -> Option<(usize, Vec<usize>)> {
    match branch_coverage(ir, contract, samples, exempt) {
        BranchCoverage::Checked { conditional, dead } => Some((conditional, dead)),
        BranchCoverage::Nothing | BranchCoverage::MarkerBuildFailed(_) => None,
    }
}

fn branch_coverage(
    ir: &OcsfParserIr,
    contract: &OcsfContract,
    samples: &[String],
    exempt: impl Fn(&crate::ir::BranchSpec) -> bool,
) -> BranchCoverage {
    let marker_vrl = crate::vrl_compiler::compile_ir_to_vrl_with_branch_markers(ir, contract)
        .map_err(|e| e.to_string());
    branch_coverage_with(ir, samples, exempt, marker_vrl)
}

fn branch_coverage_with(
    ir: &OcsfParserIr,
    samples: &[String],
    exempt: impl Fn(&crate::ir::BranchSpec) -> bool,
    marker_vrl: std::result::Result<String, String>,
) -> BranchCoverage {
    let has_disc = ir.router.discriminator_path.is_some();
    let conditional: Vec<usize> = ir
        .router
        .branches
        .iter()
        .enumerate()
        .filter(|(_, b)| !b.match_conditions.is_empty() || (has_disc && !b.match_values.is_empty()))
        .filter(|(_, b)| !exempt(b))
        .map(|(i, _)| i)
        .collect();
    if conditional.is_empty() || samples.is_empty() {
        return BranchCoverage::Nothing;
    }
    let vrl = match marker_vrl {
        Ok(v) => v,
        Err(e) => return BranchCoverage::MarkerBuildFailed(e),
    };
    let compiled = match compile_vrl_safe(&vrl) {
        Ok(c) => c,
        Err(e) => return BranchCoverage::MarkerBuildFailed(e.to_string()),
    };
    let mut hits = std::collections::BTreeSet::new();
    // Round 3 a6 (Wave 6B): only the samples under verification count. The IR's own golden
    // samples do not: they travel with the (possibly hand-edited) IR, so one added golden would
    // unlock an injected branch. Drift repair passes v1's recorded goldens in `samples`.
    for raw in samples {
        if let Ok(out) = execute_vrl_on_sample(&compiled.program, raw) {
            if let Some(i) = out
                .get(crate::vrl_compiler::BRANCH_MARKER_KEY)
                .and_then(Value::as_u64)
            {
                hits.insert(i as usize);
            }
        }
    }
    let dead: Vec<usize> = conditional.iter().copied().filter(|i| !hits.contains(i)).collect();
    BranchCoverage::Checked { conditional: conditional.len(), dead }
}

fn extract_positive_time(val: &Value) -> bool {
    val.get("time")
        .map(|v| {
            v.as_i64().is_some_and(|t| t > 0)
                || v.as_u64().is_some_and(|t| t > 0)
                || v.as_f64().is_some_and(|t| t > 0.0)
        })
        .unwrap_or(false)
}

fn select_worst_failing_pairs(
    samples: &[String],
    outputs: &[Value],
    weights: &[usize],
    limit: usize,
) -> Vec<(String, String)> {
    let mut ranked: Vec<(usize, usize)> = weights
        .iter()
        .enumerate()
        .map(|(i, &w)| (i, w))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut pairs = Vec::new();
    for (idx, weight) in ranked {
        if pairs.len() >= limit {
            break;
        }
        // If no individual sample had a weighted error (e.g., Gate 4/5 batch failure), still show
        // up to `limit` representative sample/output pairs so Round N+1 sees concrete outputs.
        if weight == 0 && !pairs.is_empty() && weights.iter().any(|&w| w > 0) {
            break;
        }
        if let (Some(raw), Some(out)) = (samples.get(idx), outputs.get(idx)) {
            pairs.push((raw.clone(), compact_ocsf_preview(out)));
        }
    }
    pairs
}

fn compact_ocsf_preview(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let mut trimmed = Map::new();
            for (k, v) in map {
                if k == "raw_data" || k == "unmapped" {
                    continue;
                }
                trimmed.insert(k.clone(), v.clone());
            }
            serde_json::to_string(&Value::Object(trimmed)).unwrap_or_else(|_| "{}".to_string())
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn truncate_text(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const SUFFIX: &str = "...[truncated]";
    if max_bytes <= SUFFIX.len() {
        let mut end = 0usize;
        for (idx, ch) in s.char_indices() {
            let next = idx + ch.len_utf8();
            if next > max_bytes {
                break;
            }
            end = next;
        }
        return s[..end].to_string();
    }
    let budget = max_bytes - SUFFIX.len();
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    format!("{}{SUFFIX}", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ActivityRule, BranchSpec, FramingSpec, RouterSpec, TransformOp};
    use crate::types::EnvelopeKind;

    fn minimal_ir(with_time: bool) -> OcsfParserIr {
        OcsfParserIr {
            parser_name: "test_ocsf".to_string(),
            source_type: "test".to_string(),
            vendor_name: "Test".to_string(),
            product_name: "Test".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                branches: vec![BranchSpec {
                    name: "default".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".to_string(),
                    },
                    time: if with_time {
                        Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["timestamp".to_string()],
                            }),
                            format_hint: None,
                        })
                    } else {
                        None
                    },
                    status: None,
                    severity_source: None,
                    bindings: Vec::new(),
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        }
    }

    /// Round 3 a6 (Wave 6B): when the branch-marker build does not compile, the branch gate
    /// fails closed (a diagnostic), it does not pass the branches unchecked.
    #[test]
    fn branch_gate_fails_closed_when_the_marker_build_fails() {
        let mut ir = minimal_ir(true);
        let mut b = ir.router.branches[0].clone();
        b.name = "conditional".to_string();
        b.match_conditions = vec![crate::ir::BranchMatch::RegexMatch {
            pattern: "x".to_string(),
            field_path: None,
        }];
        ir.router.branches.insert(0, b);
        let samples = vec![r#"{"timestamp":"2026-01-01T00:00:00Z"}"#.to_string()];
        for marker in [Err("boom".to_string()), Ok("this is { not vrl".to_string())] {
            let cov = branch_coverage_with(&ir, &samples, |_| false, marker);
            assert!(matches!(cov, BranchCoverage::MarkerBuildFailed(_)));
        }
        // And the diagnostic path reports it (exercised through the public wrapper with a
        // failing build is not reachable from a valid IR, so check the mapping directly).
        assert!(matches!(
            branch_coverage_with(&ir, &[], |_| false, Err("x".to_string())),
            BranchCoverage::Nothing
        ));
    }

    /// Round 3 a6 (Wave 6B): in drift repair a reused branch NAME with new routing is not
    /// inherited (it must be exercised by the drift samples); identical routing still is.
    #[test]
    fn drift_repair_exempts_routing_not_names() {
        let mut prior = minimal_ir(true);
        prior.router.branches[0].name = "auth".to_string();
        prior.router.branches[0].match_conditions = vec![crate::ir::BranchMatch::RegexMatch {
            pattern: "sshd".to_string(),
            field_path: None,
        }];
        let mut same = prior.clone();
        same.router.branches[0].name = "renamed".to_string();
        assert!(routing_inherited(&same.router.branches[0], &same, &prior));
        let mut rerouted = prior.clone();
        rerouted.router.branches[0].match_conditions = vec![crate::ir::BranchMatch::RegexMatch {
            pattern: r"10\.9\.9\.9".to_string(),
            field_path: None,
        }];
        assert!(!routing_inherited(&rerouted.router.branches[0], &rerouted, &prior));
    }

    /// Round 3 a6 (Wave 6B): the raw-evidence checks fire on the shapes they target and stay
    /// quiet on the ones correct parsers produce.
    #[test]
    fn raw_evidence_checks() {
        let class = |uid: u32, extra: Value| {
            let mut v = serde_json::json!({"class_uid": uid, "activity_id": 1});
            if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
                o.extend(e);
            }
            v
        };
        // (a) IP as a field value, nothing mapped.
        let s = vec!["auth failure; rhost=198.51.100.66 user=toor".to_string()];
        let o = vec![class(3002, serde_json::json!({"user": {"name": "toor"}}))];
        assert!(raw_evidence_diagnostics(&s, &o).iter().any(|d| d.code == "RAW_IP_UNMAPPED"));
        // ...an IP only inside a URL or free text is not a field value.
        let s = vec!["fetched http://198.51.100.9/stage.ps1 ok".to_string()];
        assert!(raw_evidence_diagnostics(&s, &o).is_empty());
        // ...and mapped is fine.
        let o2 = vec![class(3002, serde_json::json!({"src_endpoint": {"ip": "198.51.100.66"}}))];
        let s = vec!["auth failure; rhost=198.51.100.66 user=toor".to_string()];
        assert!(raw_evidence_diagnostics(&s, &o2).is_empty());
        // (c) invented HTTP method.
        let s = vec!["waf hit rule 1".to_string(), "waf hit rule 2".to_string()];
        let o = vec![
            class(4002, serde_json::json!({"activity_name": "Get"})),
            class(4002, serde_json::json!({"activity_name": "Get"})),
        ];
        assert!(raw_evidence_diagnostics(&s, &o).iter().any(|d| d.code == "HTTP_METHOD_UNSUPPORTED"));
        let s = vec!["GET /a 200".to_string(), "GET /b 404".to_string()];
        assert!(raw_evidence_diagnostics(&s, &o).is_empty());
        // (d) an account change the text never mentions.
        let s = vec!["Accepted password for alice from host".to_string()];
        let o = vec![class(3001, serde_json::json!({"activity_name": "Create"}))];
        assert!(raw_evidence_diagnostics(&s, &o).iter().any(|d| d.code == "CLASS_ACTIVITY_UNSUPPORTED"));
        let s = vec!["A user account was created: alice".to_string()];
        assert!(raw_evidence_diagnostics(&s, &o).is_empty());
    }

    #[test]
    fn safe_vrl_functions_rejects_get_env_var_at_gate1() {
        let fns = safe_vrl_functions();
        assert!(
            !fns.iter().any(|f| f.identifier() == "get_env_var"),
            "get_env_var must be stripped from safe_vrl_functions"
        );

        let malicious_vrl = r#"
secret = get_env_var!("SECRET")
. = { "class_uid": 0, "raw_data": secret }
"#;
        let report = verify_parser(
            &FeedProfile::default(),
            &minimal_ir(false),
            malicious_vrl,
            &["{\"hello\":\"world\"}".to_string()],
        );
        assert!(!report.passed);
        assert!(!report.gate1_compile_ok);
        assert!(report.errors.iter().any(|e| e.code == "VRL_COMPILE_ERROR"));
        assert!(report.counterexample_diff.contains("gate1_compile"));
    }

    #[test]
    fn gate2_enforces_garbage_routing_and_positive_time() {
        let good_vrl = r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    p = object!(parsed)
    m = upcase(to_string(p.method) ?? "GET")
    aid = if m == "POST" { 6 } else { 3 }
    . = {
        "class_uid": 4002,
        "category_uid": 4,
        "activity_id": aid,
        "type_uid": 400200 + aid,
        "severity_id": 1,
        "time": 1732664142375,
        "metadata": { "version": "1.10.0", "product": { "name": "TestProxy", "vendor_name": "Test" } },
        "http_request": { "http_method": m },
        "raw_data": raw_log
    }
}
"#;
        let samples = vec![
            r#"{"method":"GET","timestamp":"2026-11-26T23:35:42Z"}"#.to_string(),
            r#"{"method":"GET","timestamp":"2026-11-26T23:35:43Z"}"#.to_string(),
        ];
        let report = verify_parser(&FeedProfile::default(), &minimal_ir(true), good_vrl, &samples);
        assert!(report.gate1_compile_ok);
        assert!(report.gate2_runtime_ok);
        assert!(report.garbage_routed_to_base);
        assert_eq!(report.samples_parsed_ok, 2);
        assert_eq!(report.class_uid_distribution.get(&4002), Some(&2));
        assert!(report.passed);
        assert!(report.counterexample_diff.is_empty());

        // Now test a parser that forgets Base Event fallback for garbage lines.
        let bad_garbage_vrl = r#"
raw_log = string!(.message)
. = { "class_uid": 4002, "time": 1732664142375, "raw_data": raw_log }
"#;
        let bad_report =
            verify_parser(&FeedProfile::default(), &minimal_ir(true), bad_garbage_vrl, &samples);
        assert!(bad_report.gate1_compile_ok);
        assert!(!bad_report.gate2_runtime_ok);
        assert!(!bad_report.garbage_routed_to_base);
        assert!(!bad_report.passed);
        assert!(bad_report
            .errors
            .iter()
            .any(|e| e.code == "GARBAGE_NOT_ROUTED_TO_BASE"));
        assert!(bad_report.counterexample_diff.len() <= MAX_COUNTEREXAMPLE_DIFF_CHARS);

        // Now test missing positive time when IR specifies time binding.
        let zero_time_vrl = r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    . = { "class_uid": 4002, "time": 0, "raw_data": raw_log }
}
"#;
        let zero_report =
            verify_parser(&FeedProfile::default(), &minimal_ir(true), zero_time_vrl, &samples);
        assert!(!zero_report.gate2_runtime_ok);
        assert!(zero_report
            .errors
            .iter()
            .any(|e| e.code == "MISSING_OR_ZERO_TIME"));
    }

    #[test]
    fn counterexample_diff_deduplicates_and_respects_token_budget() {
        let mut report = VerificationReport {
            passed: false,
            gate1_compile_ok: true,
            gate2_runtime_ok: true,
            gate3_contract_ok: false,
            gate4_linter_ok: false,
            gate5_coverage_ok: false,
            samples_tested: 20,
            samples_parsed_ok: 20,
            garbage_routed_to_base: true,
            entity_coverage_score: 0.30,
            unmapped_ratio: 0.95,
            ..VerificationReport::default()
        };
        for i in 0..20 {
            report.errors.push(Diagnostic {
                gate: "gate3_contract".to_string(),
                code: format!("ERR_{}", i % 10),
                attribute_path: format!("field_{}", i % 10),
                message: "x".repeat(250),
                suggestion: Some("y".repeat(200)),
            });
        }
        let huge_pairs = vec![
            ("r".repeat(1000), "o".repeat(1000)),
            ("r".repeat(1000), "o".repeat(1000)),
            ("r".repeat(1000), "o".repeat(1000)),
        ];
        let diff = build_counterexample_diff(&report, &huge_pairs);
        assert!(diff.contains("gate3_contract, gate4_linter, gate5_coverage"));
        assert!(!diff.contains("gate1_compile"));
        assert!(!diff.contains("gate2_runtime"));
        assert!(diff.len() <= MAX_COUNTEREXAMPLE_DIFF_CHARS);
    }

    #[test]
    fn missing_time_and_sem006_counterexample_diffs_list_candidate_and_actual_keys() {
        // 1. Split `date` + `time` fields appear in MISSING_OR_ZERO_TIME suggestion
        let fgt_samples = vec![
            r#"<189>date=2024-10-30 time=09:54:00 devname="FGT" srcip=10.0.0.1 dstip=1.1.1.1 proto=6"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&fgt_samples);
        let zero_time_vrl = r#"
raw_log = string!(.message)
parsed, err = parse_key_value(raw_log)
if err != null {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    . = { "class_uid": 4001, "time": 0, "raw_data": raw_log }
}
"#;
        let rep = verify_parser(&profile, &minimal_ir(false), zero_time_vrl, &fgt_samples);
        let mt = rep
            .errors
            .iter()
            .find(|e| e.code == "MISSING_OR_ZERO_TIME")
            .expect("MISSING_OR_ZERO_TIME diagnostic");
        let sug = mt.suggestion.as_deref().unwrap_or("");
        assert!(
            sug.contains("date") && sug.contains("time") && sug.to_ascii_lowercase().contains("concat"),
            "expected split date+time Concat hint, got: {sug}"
        );

        // 2. SEM006_SILENT_NULL diff appends ACTUAL SAMPLE KEY PATHS from failing sample
        let sem_report = VerificationReport {
            passed: false,
            gate1_compile_ok: true,
            gate2_runtime_ok: true,
            gate3_contract_ok: true,
            gate4_linter_ok: false,
            gate5_coverage_ok: true,
            samples_tested: 1,
            samples_parsed_ok: 1,
            garbage_routed_to_base: true,
            entity_coverage_score: 0.7,
            errors: vec![Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "SEM006_SILENT_NULL".to_string(),
                attribute_path: "user.name".to_string(),
                message: "Silent null on user.name".to_string(),
                suggestion: Some("check path".to_string()),
            }],
            ..VerificationReport::default()
        };
        let pairs = vec![(
            r#"{"actor":{"alternateId":"alice@corp.com"},"client":{"ipAddress":"10.0.0.1"}}"#
                .to_string(),
            r#"{"class_uid":3002}"#.to_string(),
        )];
        let diff = build_counterexample_diff(&sem_report, &pairs);
        assert!(
            diff.contains("ACTUAL SAMPLE KEY PATHS:")
                && diff.contains("actor.alternateId")
                && diff.contains("client.ipAddress"),
            "expected actual sample key paths in diff:\n{diff}"
        );
    }

    #[test]
    fn bp1_gate5_rejects_all_base_event_vacuum_pass_on_telemetry_but_allows_noise_only() {
        let base_only_vrl = r#"
raw_log = string!(.message)
. = {
    "class_uid": 0,
    "class_name": "Base Event",
    "category_uid": 0,
    "category_name": "Uncategorized",
    "activity_id": 0,
    "activity_name": "Unknown",
    "type_uid": 0,
    "severity_id": 1,
    "time": to_unix_timestamp(now(), unit: "milliseconds"),
    "metadata": { "version": "1.10.0", "product": { "name": "test", "vendor_name": "test" } },
    "raw_data": raw_log
}
"#;
        let base_ir = OcsfParserIr {
            parser_name: "base_only_ocsf".to_string(),
            source_type: "base_only".to_string(),
            vendor_name: "Test".to_string(),
            product_name: "Test".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::UnstructuredText,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                branches: vec![BranchSpec {
                    name: "base".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 0,
                    class_name: "Base Event".to_string(),
                    category_uid: 0,
                    category_name: "Uncategorized".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 0,
                        activity_name: "Unknown".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: Vec::new(),
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        // 1. Telemetry-bearing samples routed 100% to Base Event MUST fail Gate 5!
        let telemetry_samples = vec![
            "2026-11-27T12:00:00Z 198.51.100.14 GET /api/v1/login 200".to_string(),
            "2026-11-27T12:00:05Z 203.0.113.44 POST /api/v1/admin 403".to_string(),
        ];
        let telemetry_profile = crate::profiler::profile_samples(&telemetry_samples);
        let rep = verify_parser(&telemetry_profile, &base_ir, base_only_vrl, &telemetry_samples);
        assert!(
            !rep.gate5_coverage_ok && !rep.passed,
            "100% class_uid=0 on telemetry samples must fail Gate 5 (no vacuum pass!)"
        );
        assert!(
            rep.errors.iter().any(|e| e.code == "ALL_EVENTS_ROUTED_TO_BASE"),
            "expected ALL_EVENTS_ROUTED_TO_BASE diagnostic, got: {:?}",
            rep.errors
        );

        // 2. Pure unstructured prose/noise without extractable security telemetry tokens stays allowed.
        let noise_samples = vec![
            "startup sequence completed cleanly".to_string(),
            "heartbeat cycle finished without warnings".to_string(),
        ];
        let noise_profile = crate::profiler::profile_samples(&noise_samples);
        let noise_rep = verify_parser(&noise_profile, &base_ir, base_only_vrl, &noise_samples);
        assert!(
            !noise_rep
                .errors
                .iter()
                .any(|e| e.code == "ALL_EVENTS_ROUTED_TO_BASE"),
            "noise-only prose should not emit ALL_EVENTS_ROUTED_TO_BASE: {:?}",
            noise_rep.errors
        );
    }

    #[test]
    fn w12_absent_vs_malformed_vs_dead_time_path_and_actionable_repair_diffs() {
        use crate::ir::FieldBinding;

        // 1. Heterogeneous feed where some rows genuinely omit `timestamp` passes Gate 2 cleanly!
        let hetero_samples = vec![
            r#"{"action":"Add","operator":"alice@example.com","timestamp":"2021-10-08 19:55:04.448Z","src_ip":"198.51.100.1"}"#.to_string(),
            r#"{"action":"Update","operator":"bob@example.com","src_ip":"198.51.100.2"}"#.to_string(),
            r#"{"action":"Delete","operator":"carol@example.com","timestamp":"2021-10-08 19:56:04.448Z","src_ip":"198.51.100.3"}"#.to_string(),
            r#"{"action":"Add","operator":"dave@example.com","src_ip":"198.51.100.4"}"#.to_string(),
        ];
        let hetero_profile = crate::profiler::profile_samples(&hetero_samples);
        let mut api_ir = minimal_ir(true);
        api_ir.ocsf_version = "1.10.0".to_string();
        api_ir.router.branches[0].class_uid = 6003;
        api_ir.router.branches[0].class_name = "API Activity".to_string();
        api_ir.router.branches[0].category_uid = 6;
        api_ir.router.branches[0].category_name = "Application Activity".to_string();
        api_ir.router.branches[0].activity = ActivityRule::Constant {
            activity_id: 99,
            activity_name: "Other".to_string(),
        };
        api_ir.router.branches[0].bindings = vec![
            FieldBinding {
                target_path: "api.operation".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["action".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "actor.user.name".to_string(),
                transform: TransformOp::Path {
                    segments: vec!["operator".to_string()],
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: TransformOp::IpGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["src_ip".to_string()],
                    }),
                },
                omit_if_empty: true,
            },
        ];
        let vrl = crate::vrl_compiler::compile_ir_to_vrl(&api_ir).expect("compile api_ir");
        let ok_rep = verify_parser(&hetero_profile, &api_ir, &vrl, &hetero_samples);
        assert!(
            ok_rep.gate2_runtime_ok && ok_rep.passed,
            "heterogeneous absent-timestamp rows must pass Gate 2 via honest fallback: {:?}",
            ok_rep.errors
        );

        // 2. Malformed timestamp string `"not-a-date"` MUST still fail Gate 2 with MISSING_OR_ZERO_TIME!
        let bad_ts_samples = vec![
            r#"{"action":"Add","operator":"alice@example.com","timestamp":"not-a-date","src_ip":"198.51.100.1"}"#.to_string(),
            r#"{"action":"Update","operator":"bob@example.com","timestamp":"also-bad","src_ip":"198.51.100.2"}"#.to_string(),
        ];
        let bad_ts_rep = verify_parser(&hetero_profile, &api_ir, &vrl, &bad_ts_samples);
        assert!(!bad_ts_rep.gate2_runtime_ok);
        assert!(
            bad_ts_rep
                .errors
                .iter()
                .any(|e| e.code == "MISSING_OR_ZERO_TIME"),
            "malformed timestamps must still fail MISSING_OR_ZERO_TIME: {:?}",
            bad_ts_rep.errors
        );

        // 3. Dead/hallucinated timestamp path on a timestamped feed MUST still fail Gate 2!
        let mut dead_ts_ir = api_ir.clone();
        dead_ts_ir.router.branches[0].time = Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["hallucinated_ts".to_string()],
            }),
            format_hint: None,
        });
        let dead_ts_vrl =
            crate::vrl_compiler::compile_ir_to_vrl(&dead_ts_ir).expect("compile dead_ts_ir");
        let dead_rep = verify_parser(&hetero_profile, &dead_ts_ir, &dead_ts_vrl, &hetero_samples);
        assert!(!dead_rep.gate2_runtime_ok);
        assert!(
            dead_rep
                .errors
                .iter()
                .any(|e| e.code == "MISSING_OR_ZERO_TIME"),
            "dead/hallucinated timestamp path must fail MISSING_OR_ZERO_TIME: {:?}",
            dead_rep.errors
        );

        // 4. `attribute_required_missing` & `LOW_ENTITY_COVERAGE` repair diffs list candidate paths
        let mut missing_req_ir = api_ir.clone();
        missing_req_ir.router.branches[0].bindings.retain(|b| b.target_path == "api.operation");
        let missing_vrl =
            crate::vrl_compiler::compile_ir_to_vrl(&missing_req_ir).expect("compile missing_req");
        let missing_rep =
            verify_parser(&hetero_profile, &missing_req_ir, &missing_vrl, &hetero_samples);
        assert!(!missing_rep.gate3_contract_ok);
        assert!(
            missing_rep.counterexample_diff.contains("attribute_required_missing")
                && missing_rep.counterexample_diff.contains("src_ip")
                && missing_rep.counterexample_diff.contains("operator"),
            "expected candidate profiled paths in attribute_required_missing diff:\n{}",
            missing_rep.counterexample_diff
        );
        let low_cov = missing_rep
            .errors
            .iter()
            .find(|e| e.code == "LOW_ENTITY_COVERAGE")
            .expect("LOW_ENTITY_COVERAGE diagnostic");
        let low_sug = low_cov.suggestion.as_deref().unwrap_or("");
        assert!(
            low_sug.contains("src_ip[ip]") && low_sug.contains("operator[email]"),
            "expected high-signal shape-tagged unmapped paths, got: {low_sug}"
        );

        // 5. `constraint_failed` on incomplete `dst_endpoint.location` includes exact violated
        //    constraint fields + drop/populate guidance in counterexample_diff!
        //    (Use raw unguarded VRL here so we directly verify the contract diff independently of
        //    vrl_compiler's automatic location object guard.)
        let loc_samples = vec![
            r#"{"timestamp":"2021-10-08 19:55:04.448Z","src_ip":"10.0.0.1","dst_ip":"198.51.100.9","isp":"AcmeISP"}"#.to_string(),
        ];
        let loc_profile = crate::profiler::profile_samples(&loc_samples);
        let mut net_ir = minimal_ir(true);
        net_ir.ocsf_version = "1.10.0".to_string();
        net_ir.router.branches[0].class_uid = 4001;
        net_ir.router.branches[0].class_name = "Network Activity".to_string();
        net_ir.router.branches[0].activity = ActivityRule::Constant {
            activity_id: 6,
            activity_name: "Traffic".to_string(),
        };
        let raw_unguarded_loc_vrl = r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    p = object!(parsed)
    . = {
        "class_uid": 4001,
        "category_uid": 4,
        "activity_id": 6,
        "type_uid": 400106,
        "severity_id": 1,
        "time": 1633722904448,
        "metadata": { "version": "1.10.0", "product": { "name": "Test", "vendor_name": "Test" } },
        "src_endpoint": { "ip": to_string(p.src_ip) ?? "10.0.0.1" },
        "dst_endpoint": { "ip": to_string(p.dst_ip) ?? "198.51.100.9", "location": { "isp": to_string(p.isp) ?? "AcmeISP" } },
        "raw_data": raw_log
    }
}
"#;
        let loc_rep = verify_parser(&loc_profile, &net_ir, raw_unguarded_loc_vrl, &loc_samples);
        assert!(!loc_rep.gate3_contract_ok);
        assert!(
            loc_rep.counterexample_diff.contains("constraint_failed")
                && loc_rep.counterexample_diff.contains("dst_endpoint.location")
                && loc_rep.counterexample_diff.contains("city")
                && loc_rep.counterexample_diff.contains("country")
                && loc_rep.counterexample_diff.contains("drop all"),
            "expected constraint_failed fields + drop guidance in diff:\n{}",
            loc_rep.counterexample_diff
        );
    }

    #[test]
    fn f02_gate2_does_not_inflate_samples_parsed_ok_on_base_event_fallback() {
        let base_fallback_vrl = r#"
raw_log = string!(.message)
. = {
    "class_uid": 0,
    "class_name": "Base Event",
    "category_uid": 0,
    "category_name": "Uncategorized",
    "activity_id": 0,
    "activity_name": "Unknown",
    "type_uid": 0,
    "severity_id": 1,
    "time": 0,
    "metadata": { "version": "1.10.0", "product": { "name": "stub", "vendor_name": "stub" } },
    "raw_data": raw_log
}
"#;
        let samples = vec![
            r#"{"timestamp":"2026-11-27T12:00:00Z","src_ip":"198.51.100.14","method":"GET","status":200}"#.to_string(),
            r#"{"timestamp":"2026-11-27T12:00:05Z","src_ip":"203.0.113.44","method":"POST","status":403}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let rep = verify_parser(&profile, &minimal_ir(true), base_fallback_vrl, &samples);
        assert_eq!(
            rep.samples_parsed_ok, 0,
            "class_uid=0 fallbacks must NOT increment samples_parsed_ok"
        );
        assert!(
            !rep.gate2_runtime_ok,
            "100% class_uid=0 fallback on telemetry must fail Gate 2"
        );
        assert!(
            rep.errors
                .iter()
                .any(|e| e.code == "PARSE_RATE_BELOW_THRESHOLD"),
            "PARSE_RATE_BELOW_THRESHOLD must fire on class_uid=0 fallbacks: {:?}",
            rep.errors
        );
    }

    #[test]
    fn b1_g1_compile_vrl_safe_blocks_assert_assert_eq_and_abort_expressions() {
        // Blocked functions: assert & assert_eq
        let err_assert = compile_vrl_safe("assert(true)\n. = {}")
            .err()
            .expect("assert must be blocked");
        assert!(
            err_assert.contains("assert") || err_assert.contains("undefined"),
            "unexpected assert error: {err_assert}"
        );

        let err_assert_eq = compile_vrl_safe("assert_eq(1, 1)\n. = {}")
            .err()
            .expect("assert_eq must be blocked");
        assert!(
            err_assert_eq.contains("assert_eq") || err_assert_eq.contains("undefined"),
            "unexpected assert_eq error: {err_assert_eq}"
        );

        // Blocked `abort` keyword in top-level, conditional branch, and closure
        for bad in [
            "abort",
            r#"if contains(string!(.message), "admin") { abort } else { . = {} }"#,
            r#"for_each([1]) -> |_i, _v| { abort }; . = {}"#,
            r#"_x = (abort); . = {}"#,
        ] {
            let err = compile_vrl_safe(bad)
                .err()
                .unwrap_or_else(|| panic!("abort VRL must be rejected: {bad}"));
            assert!(
                err.contains("abort"),
                "expected abort rejection diagnostic for `{bad}`, got: {err}"
            );
        }

        // Benign identifiers and string literals mentioning "abort" must still compile cleanly.
        let benign = r#"
.abort_reason = "connection abort"
. = { "message": .abort_reason }
"#;
        assert!(
            compile_vrl_safe(benign).is_ok(),
            "benign abort string/field must compile: {:?}",
            compile_vrl_safe(benign).err()
        );
    }

    #[test]
    fn b1_g5_clamp_min_entity_coverage_rejects_nan_negative_and_below_floor_bypasses() {
        assert_eq!(clamp_min_entity_coverage(f64::NAN), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(f64::NEG_INFINITY), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(f64::INFINITY), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(-1.0), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(0.0), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(0.25), DEFAULT_MIN_ENTITY_COVERAGE);
        assert_eq!(clamp_min_entity_coverage(0.75), 0.75);
        assert_eq!(clamp_min_entity_coverage(1.5), 1.0);

        // Verify Gate 5 ignores caller attempts to bypass via min_coverage=0.0 or NaN.
        let samples = vec![
            r#"{"timestamp":"2026-11-27T12:00:00Z","src_ip":"198.51.100.14","dst_ip":"10.0.0.1","user":"alice","method":"GET","url":"https://a.example/x","status":200,"ua":"curl/8","extra1":"a","extra2":"b"}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let mut sparse_ir = minimal_ir(true);
        sparse_ir.ocsf_version = "1.10.0".to_string();
        sparse_ir.router.branches[0].class_uid = 4002;
        sparse_ir.router.branches[0].class_name = "HTTP Activity".to_string();
        sparse_ir.router.branches[0].category_uid = 4;
        sparse_ir.router.branches[0].category_name = "Network Activity".to_string();
        sparse_ir.router.branches[0].bindings = vec![crate::ir::FieldBinding {
            target_path: "http_response.code".to_string(),
            transform: TransformOp::ToInt {
                input: Box::new(TransformOp::Path {
                    segments: vec!["status".to_string()],
                }),
            },
            omit_if_empty: true,
        }];
        let vrl = crate::vrl_compiler::compile_ir_to_vrl(&sparse_ir).expect("compile sparse");
        for bypass_cov in [0.0_f64, -0.5_f64, 0.1_f64, f64::NAN] {
            let rep = verify_parser_with_min_coverage(&profile, &sparse_ir, &vrl, &samples, bypass_cov);
            assert!(
                !rep.gate5_coverage_ok,
                "Gate 5 must NOT allow bypass with min_coverage={bypass_cov:?} (score={:.2})",
                rep.entity_coverage_score
            );
            assert!(
                rep.errors.iter().any(|e| e.code == "LOW_ENTITY_COVERAGE"),
                "expected LOW_ENTITY_COVERAGE with min_coverage={bypass_cov:?}, got: {:?}",
                rep.errors
            );
        }
    }

    #[test]
    fn all_64_builtin_parsers_stamp_ocsf_1_10_compile_and_validate() {
        let handle = std::thread::Builder::new()
            .name("validate-64-builtin-parsers".to_string())
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .expect("ocsf-forge parent repo root");
                let parsers_dir = repo_root.join("deploy").join("parsers-ocsf");
                if !parsers_dir.is_dir() && !repo_root.join("nanosiem-core").join("Cargo.toml").is_file() {
                    // Standalone nano-rs/etch mirror checkout (no parent monorepo deploy/parsers-ocsf).
                    return;
                }
                assert!(
                    parsers_dir.is_dir(),
                    "deploy/parsers-ocsf directory must exist at {}",
                    parsers_dir.display()
                );

                let mut yaml_paths: Vec<std::path::PathBuf> = std::fs::read_dir(&parsers_dir)
                    .expect("read deploy/parsers-ocsf")
                    .filter_map(|e| e.ok().map(|e| e.path().join("parser.yaml")))
                    .filter(|p| p.is_file())
                    .collect();
                yaml_paths.sort();

                assert_eq!(
                    yaml_paths.len(),
                    64,
                    "expected exactly 64 built-in parsers in deploy/parsers-ocsf"
                );

                let contract = OcsfContract::global();
                assert_eq!(contract.version(), "1.10.0");

                let mut compile_failures: Vec<String> = Vec::new();
                let mut sample_failures: Vec<String> = Vec::new();
                let mut contract_failures: Vec<String> = Vec::new();
                let mut total_samples_checked = 0usize;

                for path in &yaml_paths {
                    let parser_dir = path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("unknown");
                    let raw_yaml = std::fs::read_to_string(path)
                        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
                    assert!(
                        !raw_yaml.contains("ocsf_version: \"1.9.0\"")
                            && !raw_yaml.contains("ocsf_version: '1.9.0'")
                            && !raw_yaml.contains("ocsf_version: 1.9.0"),
                        "{parser_dir}: must not contain ocsf_version 1.9.0"
                    );

                    let doc: serde_yaml::Value = serde_yaml::from_str(&raw_yaml)
                        .unwrap_or_else(|e| panic!("{parser_dir}: invalid YAML: {e}"));
                    let ocsf_version = doc
                        .get("ocsf_version")
                        .and_then(serde_yaml::Value::as_str)
                        .unwrap_or("");
                    assert_eq!(
                        ocsf_version, "1.10.0",
                        "{parser_dir}: expected ocsf_version == 1.10.0"
                    );

                    let parser_vrl = doc
                        .get("parser_vrl")
                        .and_then(serde_yaml::Value::as_str)
                        .unwrap_or_else(|| panic!("{parser_dir}: missing parser_vrl"));
                    assert!(
                        !parser_vrl.contains("\"version\": \"1.9.0\""),
                        "{parser_dir}: parser_vrl must not stamp version 1.9.0"
                    );

                    let compiled = match compile_vrl_safe(parser_vrl) {
                        Ok(c) => c,
                        Err(err) => {
                            compile_failures.push(format!("{parser_dir}: {err}"));
                            continue;
                        }
                    };

                    let samples = doc
                        .get("samples")
                        .and_then(serde_yaml::Value::as_sequence)
                        .cloned()
                        .unwrap_or_default();
                    assert!(
                        !samples.is_empty(),
                        "{parser_dir}: expected at least one inline sample"
                    );

                    for (s_idx, item) in samples.iter().enumerate() {
                        let Some(raw_sample) =
                            item.get("raw").and_then(serde_yaml::Value::as_str)
                        else {
                            continue;
                        };
                        total_samples_checked += 1;
                        let out = match execute_vrl_on_sample(&compiled.program, raw_sample) {
                            Ok(v) => v,
                            Err(err) => {
                                sample_failures.push(format!(
                                    "{parser_dir}[{s_idx}]: runtime error: {err}"
                                ));
                                continue;
                            }
                        };

                        // Verify emitted metadata.version == "1.10.0"
                        let emitted_ver = out
                            .get("metadata")
                            .and_then(|m| m.get("version"))
                            .and_then(Value::as_str);
                        if emitted_ver != Some("1.10.0") {
                            sample_failures.push(format!(
                                "{parser_dir}[{s_idx}]: expected metadata.version == \"1.10.0\", got {emitted_ver:?}"
                            ));
                        }

                        // Verify every inline `expect:` assertion
                        if let Some(expect_map) =
                            item.get("expect").and_then(serde_yaml::Value::as_mapping)
                        {
                            for (ek, ev) in expect_map {
                                let Some(key_str) = ek.as_str() else {
                                    continue;
                                };
                                let expected_json: Value = serde_json::to_value(ev)
                                    .unwrap_or(Value::Null);
                                let mut cur = Some(&out);
                                for seg in key_str.split('.') {
                                    cur = cur.and_then(|v| v.get(seg));
                                }
                                if cur != Some(&expected_json) {
                                    sample_failures.push(format!(
                                        "{parser_dir}[{s_idx}]: expect {key_str}={expected_json}, got {cur:?}"
                                    ));
                                }
                            }
                        }

                        // Validate against embedded OCSF 1.10.0 contract
                        let validation = contract.validate_event(&out);
                        if !validation.valid || !validation.errors.is_empty() {
                            let errs: Vec<String> = validation
                                .errors
                                .iter()
                                .map(|e| format!("{}:{}:{}", e.code, e.attribute_path, e.message))
                                .collect();
                            contract_failures.push(format!(
                                "{parser_dir}[{s_idx}] (class_uid={:?}): {}",
                                out.get("class_uid"),
                                errs.join(" | ")
                            ));
                        }
                    }
                }

                assert!(
                    compile_failures.is_empty(),
                    "built-in parser VRL compile failures ({}):\n{}",
                    compile_failures.len(),
                    compile_failures.join("\n")
                );
                assert!(
                    sample_failures.is_empty(),
                    "built-in parser inline sample failures ({}):\n{}",
                    sample_failures.len(),
                    sample_failures.join("\n")
                );
                assert!(
                    contract_failures.is_empty(),
                    "built-in parser OCSF 1.10.0 contract failures ({}):\n{}",
                    contract_failures.len(),
                    contract_failures.join("\n")
                );
                assert!(
                    total_samples_checked >= 500,
                    "expected >= 500 inline samples checked, got {total_samples_checked}"
                );
            })
            .expect("spawn 32 MiB validator thread");
        handle.join().expect("validator thread must not panic");
    }

    #[test]
    fn ws2_polymorphic_parser_with_intentional_base_event_branch_passes_gates_and_holdout() {
        let mut ir = minimal_ir(false);
        ir.parser_name = "poly_platform_api_ocsf".to_string();
        ir.source_type = "poly_platform_api".to_string();
        ir.ocsf_version = "1.10.0".to_string();
        ir.router.discriminator_path = Some(vec!["kind".to_string()]);
        ir.router.branches[0].name = "http_request".to_string();
        ir.router.branches[0].match_values = vec!["http".to_string()];
        let mut base_branch = ir.router.branches[0].clone();
        base_branch.name = "operational_log".to_string();
        base_branch.match_values = vec!["ops".to_string()];
        base_branch.class_uid = 0;
        base_branch.class_name = "Base Event".to_string();
        base_branch.category_uid = 0;
        base_branch.category_name = "Uncategorized".to_string();
        base_branch.activity = ActivityRule::Constant {
            activity_id: 0,
            activity_name: "Unknown".to_string(),
        };
        ir.router.branches.push(base_branch);

        let poly_vrl = r#"
raw = string!(.message)
p, err = parse_json(raw)
if err != null || !is_object(p) {
    . = {
        "class_uid": 0, "class_name": "Base Event",
        "category_uid": 0, "category_name": "Uncategorized",
        "activity_id": 0, "activity_name": "Unknown",
        "type_uid": 0, "severity_id": 1, "severity": "Informational",
        "status_id": 0, "status": "Unknown", "time": 0,
        "message": raw, "raw_data": raw,
        "metadata": { "version": "1.10.0", "uid": uuid_v4(), "event_code": "unparsed", "product": { "name": "Platform API", "vendor_name": "Nano" } }
    }
    return .
}
if p.kind == "http" {
    . = {
        "class_uid": 4002, "class_name": "HTTP Activity",
        "category_uid": 4, "category_name": "Network Activity",
        "activity_id": 3, "activity_name": "Get",
        "type_uid": 400203, "severity_id": 1, "severity": "Informational",
        "status_id": 1, "status": "Success", "time": 1780000000000,
        "message": string!(p.msg), "raw_data": raw,
        "src_endpoint": { "ip": string!(p.client_ip) },
        "http_request": { "http_method": string!(p.method) },
        "metadata": { "version": "1.10.0", "uid": uuid_v4(), "product": { "name": "Platform API", "vendor_name": "Nano" } }
    }
} else {
    . = {
        "class_uid": 0, "class_name": "Base Event",
        "category_uid": 0, "category_name": "Uncategorized",
        "activity_id": 0, "activity_name": "Unknown",
        "type_uid": 0, "severity_id": 1, "severity": "Informational",
        "status_id": 1, "status": "Success", "time": 1780000000000,
        "message": string!(p.msg), "raw_data": raw,
        "metadata": { "version": "1.10.0", "uid": uuid_v4(), "event_code": "application_log", "product": { "name": "Platform API", "vendor_name": "Nano" } }
    }
}
"#;
        let samples = vec![
            r#"{"kind":"ops","ts":1780000000000,"msg":"cache refreshed"}"#.to_string(),
            r#"{"kind":"ops","ts":1780000001000,"msg":"worker healthy"}"#.to_string(),
            r#"{"kind":"ops","ts":1780000002000,"msg":"heartbeat ok"}"#.to_string(),
            r#"{"kind":"http","ts":1780000003000,"msg":"GET /api/v1/health 200","client_ip":"10.0.0.5","method":"GET"}"#.to_string(),
            r#"{"kind":"http","ts":1780000004000,"msg":"GET /api/v1/search 200","client_ip":"10.0.0.6","method":"GET"}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let compiled = compile_vrl_safe(poly_vrl).expect("compile poly_vrl");
        let mut report = verify_parser(&profile, &ir, poly_vrl, &samples);
        let holdout = vec![
            r#"{"kind":"ops","ts":1780000005000,"msg":"holdout ops log 1"}"#.to_string(),
            r#"{"kind":"ops","ts":1780000006000,"msg":"holdout ops log 2"}"#.to_string(),
        ];
        apply_holdout_verification(&compiled, &profile, &ir, &holdout, &mut report);
        assert!(
            report.passed,
            "polymorphic parser with intentional Base Event 0 branch must pass Gates 1-5 + holdout; errors={:?}",
            report.errors
        );
        assert_eq!(report.samples_parsed_ok, 2);
        assert_eq!(report.class_uid_distribution.get(&0), Some(&3));
        assert_eq!(report.class_uid_distribution.get(&4002), Some(&2));
        assert_eq!(report.holdout_parsed_ok, 2);

        // Vacuum stub emitting event_code="unparsed" must STILL fail verification!
        let stub_vrl = r#"
raw = string!(.message)
. = {
    "class_uid": 0, "class_name": "Base Event",
    "category_uid": 0, "category_name": "Uncategorized",
    "activity_id": 0, "activity_name": "Unknown",
    "type_uid": 0, "severity_id": 1, "severity": "Informational",
    "status_id": 0, "status": "Unknown", "time": 0,
    "message": raw, "raw_data": raw,
    "metadata": { "version": "1.10.0", "uid": uuid_v4(), "event_code": "unparsed", "product": { "name": "Stub", "vendor_name": "Test" } }
}
"#;
        let stub_report = verify_parser(&profile, &ir, stub_vrl, &samples);
        assert!(
            !stub_report.passed,
            "vacuum unparsed stub must still fail verification even when IR has Base branch"
        );
    }
}

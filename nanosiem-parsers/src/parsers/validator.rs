// SPDX-License-Identifier: AGPL-3.0-or-later

//! VRL Validator Module
//!
//! Provides VRL (Vector Remap Language) validation and testing capabilities
//! using native VRL compilation (no Docker required).
//!
//! ## Features
//!
//! - **Security validation**: Blocks dangerous patterns before compilation
//! - **Native compilation**: Uses the `vrl` crate for syntax validation
//! - **Test execution**: Run VRL against sample inputs to verify behavior
//!
//! ## Security
//!
//! VRL is sandboxed by design - it cannot execute shell commands or access
//! the filesystem. This validator adds additional security checks for:
//! - TOML injection (VRL is embedded in Vector TOML configs)
//! - Size and complexity limits
//! - Suspicious patterns that may indicate obfuscation

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;
use thiserror::Error;

use super::types::{ParserTestResult, VrlValidationResult};
use nanosiem_core::identity::gate::{IdentityNormalizer, NormalizerCheck, NormalizerOrigin};

#[path = "validator_exec_bounds.rs"]
pub mod exec_bounds;

#[derive(Error, Debug)]
pub enum VrlValidatorError {
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("VRL syntax error: {0}")]
    SyntaxError(String),
    #[error("Security violation: {0}")]
    SecurityViolation(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Execution error: {0}")]
    ExecutionError(String),
    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),
    /// Every parser-test worker slot is taken (HTTP 429, NAN-5234).
    #[error("{0}")]
    Busy(String),
}

/// Dangerous patterns that should be blocked in VRL code
/// Note: These are checked as function calls (with parentheses) to avoid
/// false positives on legitimate field names like "Execution" or "SystemTime"
const DANGEROUS_PATTERNS: &[(&str, &str)] = &[
    ("'''", "Triple single quotes can break TOML structure"),
    ("\\x00", "Null byte injection attempt"),
    ("\\0", "Null byte injection attempt"),
];

/// Dangerous function patterns - checked with word boundaries to avoid
/// false positives on field names like "Execution", "SystemTime", etc.
const DANGEROUS_FUNCTION_PATTERNS: &[(&str, &str)] = &[
    ("exec(", "Potential command execution attempt"),
    ("exec!(", "Potential command execution attempt"),
    ("system(", "Potential system call attempt"),
    ("system!(", "Potential system call attempt"),
    ("shell(", "Potential shell execution attempt"),
    ("shell!(", "Potential shell execution attempt"),
    (
        "get_env_var(",
        "Environment variable access leaks API process secrets",
    ),
    (
        "get_env_var!(",
        "Environment variable access leaks API process secrets",
    ),
    ("http_request(", "Outbound HTTP from API process (SSRF risk)"),
    ("http_request!(", "Outbound HTTP from API process (SSRF risk)"),
    ("dns_lookup(", "DNS query from API process (exfiltration risk)"),
    ("dns_lookup!(", "DNS query from API process (exfiltration risk)"),
    ("reverse_dns(", "DNS query from API process (exfiltration risk)"),
    ("reverse_dns!(", "DNS query from API process (exfiltration risk)"),
    ("get_hostname(", "Host info disclosure from API process"),
    ("get_hostname!(", "Host info disclosure from API process"),
];

/// Suspicious patterns that generate warnings
const SUSPICIOUS_PATTERNS: &[(&str, &str)] = &[
    ("\\x", "Hex escape sequences may indicate obfuscation"),
    ("\\u", "Unicode escape sequences may indicate obfuscation"),
];

/// The security-filtered stdlib lives in [`super::vrl_functions`], shared with
/// the AI parser prompt catalog so the model is told exactly what compiles.
pub use super::vrl_functions::VrlRegistry;

/// Longest a save, publish or deploy waits in total for a parser-test worker
/// slot (NAN-5401) before answering [`VrlValidatorError::Busy`]. Each attempt
/// already queues for [`super::test_sandbox::DEPLOY_GATE_ADMISSION_WAIT`], so
/// this is a handful of re-queues, not a spin.
pub const BOUNDED_VALIDATION_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Re-run `attempt` while it finds no parser-test worker slot (NAN-5401):
/// saves, publishes and deploys wait their turn instead of answering busy,
/// for at most [`BOUNDED_VALIDATION_MAX_WAIT`] in total. Past that the last
/// busy answer is returned with a message saying how long it waited, which
/// the save paths turn into a retryable 503 (never an invalid-VRL verdict).
async fn until_admitted<T, F, Fut>(attempt: F) -> Result<T, VrlValidatorError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, VrlValidatorError>>,
{
    until_admitted_within(BOUNDED_VALIDATION_MAX_WAIT, attempt).await
}

async fn until_admitted_within<T, F, Fut>(max_wait: std::time::Duration, mut attempt: F) -> Result<T, VrlValidatorError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, VrlValidatorError>>,
{
    let started = tokio::time::Instant::now();
    loop {
        match attempt().await {
            Err(VrlValidatorError::Busy(_)) if started.elapsed() < max_wait => {
                tracing::info!("Every parser-test worker slot is busy; the VRL validation keeps waiting for one");
            }
            Err(VrlValidatorError::Busy(_)) => {
                let waited = started.elapsed().as_secs();
                tracing::warn!(waited_secs = waited, "VRL validation gave up waiting for a parser-test worker slot");
                return Err(VrlValidatorError::Busy(format!(
                    "VRL validation waited {waited}s for a parser validation worker and every one stayed busy. \
                     Nothing was marked invalid; retry in a minute."
                )));
            }
            other => return other,
        }
    }
}

#[cfg(test)]
use super::vrl_functions::parser_vrl_functions;

/// Replace VRL's runtime byte spans (`at (START:END)`) with the 1-based line
/// and column an analyst sees in the parser editor.
///
/// VRL deliberately exposes source byte offsets in runtime errors. Those are
/// useful to a compiler but look like impossible line numbers in the UI, and
/// UTF-8 before the failing expression means they cannot be treated as
/// character offsets. Invalid or unrecognized spans are left untouched so this
/// formatter never hides upstream diagnostic information.
fn humanize_runtime_spans(vrl_code: &str, error: &str) -> String {
    static RUNTIME_SPAN: OnceLock<regex::Regex> = OnceLock::new();
    let span_pattern = RUNTIME_SPAN.get_or_init(|| {
        regex::Regex::new(r"\bat \((\d+):(\d+)\)").expect("static VRL span regex must compile")
    });

    span_pattern
        .replace_all(error, |captures: &regex::Captures<'_>| {
            let Some(start) = captures
                .get(1)
                .and_then(|m| m.as_str().parse::<usize>().ok())
            else {
                return captures[0].to_string();
            };
            let Some(end) = captures
                .get(2)
                .and_then(|m| m.as_str().parse::<usize>().ok())
            else {
                return captures[0].to_string();
            };

            let valid_span = start <= end
                && end <= vrl_code.len()
                && vrl_code.is_char_boundary(start)
                && vrl_code.is_char_boundary(end);
            if !valid_span {
                return captures[0].to_string();
            }

            let source_before = &vrl_code[..start];
            let line = source_before.bytes().filter(|byte| *byte == b'\n').count() + 1;
            let line_start = source_before.rfind('\n').map_or(0, |offset| offset + 1);
            let column = vrl_code[line_start..start].chars().count() + 1;

            format!("at line {line}, column {column}")
        })
        .into_owned()
}

/// Maximum allowed VRL code size (1MB)
const MAX_VRL_SIZE: usize = 1024 * 1024;

/// Maximum allowed nesting depth
const MAX_NESTING_DEPTH: i32 = 20;

/// NAN-5889 review: a fingerprint of the safety rules every validation
/// applies (the blocked and suspicious pattern tables and the size and
/// nesting limits), for the compile-verdict caches' keys: a verdict is
/// reused only under the rules that produced it.
pub(crate) fn safety_rules_fingerprint(digest: &mut sha2::Sha256) {
    use sha2::Digest;
    for (table, rows) in [
        ("dangerous", DANGEROUS_PATTERNS),
        ("dangerous_function", DANGEROUS_FUNCTION_PATTERNS),
        ("suspicious", SUSPICIOUS_PATTERNS),
    ] {
        digest.update(table.as_bytes());
        digest.update([0u8]);
        for (pattern, reason) in rows {
            digest.update(pattern.as_bytes());
            digest.update([0u8]);
            digest.update(reason.as_bytes());
            digest.update([0u8]);
        }
    }
    digest.update(b"null byte escape allowed in regex literals");
    digest.update((MAX_VRL_SIZE as u64).to_be_bytes());
    digest.update(MAX_NESTING_DEPTH.to_be_bytes());
}

/// `vrl` with every `\x00` that stands inside a regex literal (`r'...'`) blanked out. There it is
/// a pattern that matches a NUL byte, which is how a parser removes one: the shipped `linux_auditd`
/// parser splits a hex-encoded command line on it. In a string it would write one (NAN-6314).
fn without_regex_null_escapes(vrl: &str) -> std::borrow::Cow<'_, str> {
    const ESCAPE: &str = "\\x00";
    if !vrl.contains(ESCAPE) {
        return vrl.into();
    }
    let bytes = vrl.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@');
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            quote @ (b'"' | b'\'') => {
                let regex = quote == b'\''
                    && i >= 1
                    && bytes[i - 1] == b'r'
                    && !(i >= 2 && word(bytes[i - 2]));
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if regex && bytes[i..].starts_with(ESCAPE.as_bytes()) {
                        out[i..i + ESCAPE.len()].fill(b' ');
                    }
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    // Only whole ASCII sequences were replaced, so this is still UTF-8.
    String::from_utf8(out).map_or_else(|_| vrl.into(), Into::into)
}

/// VRL Validator for syntax checking and security validation
///
/// Uses native VRL compilation for validation - no Docker required.
#[derive(Debug, Clone, Default)]
pub struct VrlValidator {
    /// The function registry programs compile against (NAN-4912 P3): the
    /// event-parser allowlist unless built with [`Self::for_enrichment`].
    registry: VrlRegistry,
    /// Where sample tests execute (NAN-5234): a resource-limited worker
    /// process unless this validator is itself running inside one.
    isolation: Isolation,
    /// The worker's bounds (NAN-5406): interactive unless this validator runs
    /// the OCSF gate before a publish or deploy.
    budget: super::test_sandbox::Budget,
}

/// Where a [`VrlValidator`] executes test programs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Isolation {
    /// A one-shot worker process ([`super::test_sandbox`]).
    #[default]
    WorkerProcess,
    /// The calling process: only for code already inside a worker.
    InProcess,
}

impl VrlValidator {
    /// A validator for event-parser VRL (the parser allowlist).
    pub fn new() -> Self {
        Self {
            registry: VrlRegistry::Parser,
            isolation: Isolation::WorkerProcess,
            budget: super::test_sandbox::Budget::Interactive,
        }
    }

    /// A validator for `registry` (the parser-test worker rebuilds the
    /// caller's validator from a job).
    pub(crate) fn for_registry(registry: VrlRegistry) -> Self {
        Self {
            registry,
            isolation: Isolation::WorkerProcess,
            budget: super::test_sandbox::Budget::Interactive,
        }
    }

    /// This validator, executing tests in the calling process. Only for code
    /// that already runs inside a resource-limited worker (Nano Pipe
    /// previews, NAN-4919).
    pub(crate) fn inside_worker(mut self) -> Self {
        self.isolation = Isolation::InProcess;
        self
    }

    /// This validator, running its worker jobs under the deploy gate budget
    /// (NAN-5406, [`super::test_sandbox::Budget::DeployGate`]). Only for the
    /// OCSF sample gate before a publish or deploy goes live.
    pub fn for_deploy_gate(mut self) -> Self {
        self.budget = super::test_sandbox::Budget::DeployGate;
        self
    }

    /// Execute a parser-test job (NAN-5234). `Ok(Err(_))` is a bound the
    /// program hit (deadline, memory/CPU, output size): the caller reports it
    /// as the test's failure. `Err(_)` is a refusal (busy, invalid, no
    /// isolation available).
    async fn execute_job(
        &self,
        work: super::test_sandbox::Work,
    ) -> Result<Result<super::test_sandbox::Outcome, String>, VrlValidatorError> {
        use super::test_sandbox::{self, ParserTestJob};
        let job = ParserTestJob {
            registry: self.registry,
            work,
        };
        let executed = match self.isolation {
            Isolation::WorkerProcess => test_sandbox::run_under(&job, self.budget).await,
            Isolation::InProcess => test_sandbox::run_in_process(job).await,
        };
        match executed {
            Ok(outcome) => Ok(Ok(outcome)),
            Err(error) if error.is_execution_bound() => Ok(Err(error.to_string())),
            Err(error) => Err(error.into()),
        }
    }

    /// A validator for enrichment normalize programs, which may also call
    /// the enrichment-only functions (`log` for dead-letter warnings).
    pub fn for_enrichment() -> Self {
        Self {
            registry: VrlRegistry::Enrichment,
            isolation: Isolation::WorkerProcess,
            budget: super::test_sandbox::Budget::Interactive,
        }
    }

    /// Create a validator that doesn't use Docker (legacy API, now same as new())
    #[deprecated(note = "Docker is no longer used; use new() instead")]
    pub fn without_docker() -> Self {
        Self::new()
    }

    /// NAN-1197: source-text security check for an enrichment parser's
    /// `normalize_vrl`.
    ///
    /// The generated enrichment lane embeds this VRL verbatim into a Vector TOML
    /// `source = '''…'''` literal (`vector_config::deploy::generate_enrichment_lane`).
    /// Unlike a log parser's `parser_vrl`, `normalize_vrl` reaches the active
    /// config through `guard_enrichment_lane`, which only *compiles* the VRL and
    /// asserts its output shape — it never ran the source-text checks that block
    /// a `'''` / TOML-section-header breakout. A `normalize_vrl` that compiles to
    /// a valid record but contains `…''' \n[sinks.exfil]…` inside a VRL string
    /// literal would close the TOML literal and append an attacker sink. This
    /// runs exactly the `'''` / blocked-function / TOML-header checks
    /// `validate_vrl` applies to `parser_vrl`, without re-compiling (the
    /// encoding-contract guard compiles separately).
    pub fn check_normalize_vrl_safety(&self, vrl_code: &str) -> Result<(), VrlValidatorError> {
        if vrl_code.len() > MAX_VRL_SIZE {
            return Err(VrlValidatorError::SecurityViolation(format!(
                "normalize VRL exceeds maximum size of {MAX_VRL_SIZE} bytes (got {} bytes)",
                vrl_code.len()
            )));
        }
        self.check_security_patterns(vrl_code)?;
        self.check_toml_injection(vrl_code)?;
        Ok(())
    }

    /// Validate VRL code for syntax and security issues
    ///
    /// This performs:
    /// 1. Security pattern checks (blocks dangerous patterns)
    /// 2. Size and complexity limits
    /// 3. Basic syntax validation (balanced brackets, etc.)
    /// 4. Native VRL compilation check
    pub async fn validate_vrl(
        &self,
        vrl_code: &str,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        self.validate_stored(vrl_code, Compile::InThisProcess).await
    }

    /// [`Self::validate_vrl`] with the compile in the bounded parser-test
    /// worker (NAN-5400): the same verdict, warnings and error text, but the
    /// tenant program never compiles in this process. The text gates run here
    /// first, so a refused program never costs a worker. `Err` only when no
    /// worker is available ([`VrlValidatorError::Busy`] is a 429); a program
    /// that exhausts the worker's bounds is an invalid result saying so.
    pub async fn validate_vrl_isolated(
        &self,
        vrl_code: &str,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        let gates = self.validate_before_test(vrl_code).await?;
        if !gates.valid {
            return Ok(gates);
        }
        match self
            .execute_job(super::test_sandbox::Work::Validate {
                code: vrl_code.to_string(),
            })
            .await?
        {
            Ok(super::test_sandbox::Outcome::Validate(result)) => Ok(result),
            Ok(_) => Err(VrlValidatorError::ExecutionError(
                "Invalid parser test worker response".into(),
            )),
            Err(bound) => Ok(VrlValidationResult {
                valid: false,
                error: Some(format!("VRL validation stopped: {bound}")),
                warnings: gates.warnings,
            }),
        }
    }

    /// NAN-5401: [`Self::validate_vrl`] for the paths that persist or deploy
    /// tenant VRL (log source and parser save, validate, publish, deploy and
    /// OCSF attestation). The AI parser loops use
    /// [`Self::validate_vrl_interactive`] instead.
    ///
    /// In a process with a parser-test worker (the API and jobs binaries
    /// register one in `main`), the compile runs in the bounded worker under
    /// the deploy-gate budget ([`super::test_sandbox::Budget::DeployGate`]):
    /// the same verdict, but a save waits for a slot behind interactive tests
    /// (re-queuing every [`super::test_sandbox::DEPLOY_GATE_ADMISSION_WAIT`])
    /// and answers [`VrlValidatorError::Busy`] only after waiting
    /// [`BOUNDED_VALIDATION_MAX_WAIT`] in total (the request's own deadline
    /// may end it sooner). It also gets the deploy gate's compile
    /// allowance, so whatever saves also publishes. Waiting cannot deadlock:
    /// a request that already holds an admission ([`super::test_sandbox::admitted`])
    /// takes turns in its own slot instead of asking for another.
    ///
    /// A process with no worker executable (library callers, test harnesses,
    /// examples) compiles in-process as before: it is not the API, so there
    /// is no tenant traffic to bound there, and failing closed would break
    /// every non-service caller. Code already inside a worker also compiles
    /// in-process.
    pub async fn validate_vrl_bounded(
        &self,
        vrl_code: &str,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        match self.bounded_route(super::test_sandbox::current_executor()) {
            Some(bounded) => until_admitted(|| bounded.validate_vrl_isolated(vrl_code)).await,
            None => self.validate_vrl(vrl_code).await,
        }
    }

    /// Whether these programs may be compiled in a service process (NAN-6314): each compiles, and
    /// that takes at most [`super::test_sandbox::MAX_INSTALL_BYTES`]. Runs in the worker, with the
    /// waiting of [`Self::validate_vrl_bounded`] but not its fallback: a process without a worker
    /// refuses, because what follows a pass is a compile in that process.
    pub async fn check_compiles(
        &self,
        checks: Vec<super::test_sandbox::CompileCheck>,
    ) -> Result<Result<(), super::test_sandbox::CompileRefusal>, VrlValidatorError> {
        use super::test_sandbox::{CompileRefusal, Outcome, Work};
        let validator = self.clone().for_deploy_gate();
        match until_admitted(|| validator.execute_job(Work::Compiles(checks.clone()))).await? {
            Ok(Outcome::Compiles(verdict)) => Ok(verdict),
            Ok(_) => Err(VrlValidatorError::ExecutionError("Invalid parser test worker response".into())),
            Err(bound) => Ok(Err(CompileRefusal {
                index: None,
                reason: format!("VRL validation stopped: {bound}"),
            })),
        }
    }

    /// [`Self::validate_vrl`] for the AI parser loops (NAN-5401): model-written
    /// VRL compiles in the bounded worker under the **interactive** budget
    /// ([`super::test_sandbox::Budget::Interactive`]), one attempt, so a busy
    /// pool answers [`VrlValidatorError::Busy`] to the loop (as a parser test
    /// does) instead of queueing behind saves with the deploy-gate CPU
    /// allowance. With no worker executable it compiles in-process.
    pub async fn validate_vrl_interactive(
        &self,
        vrl_code: &str,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        match self.interactive_route(super::test_sandbox::current_executor()) {
            Some(bounded) => bounded.validate_vrl_isolated(vrl_code).await,
            None => self.validate_vrl(vrl_code).await,
        }
    }

    /// [`Self::validate_vrl_collect_errors`], bounded as
    /// [`Self::validate_vrl_interactive`] is (NAN-5401): for the AI parser
    /// loops, which validate model-written VRL round after round.
    pub async fn validate_vrl_collect_errors_interactive(
        &self,
        vrl_code: &str,
    ) -> Result<(VrlValidationResult, Vec<String>), VrlValidatorError> {
        let Some(bounded) = self.interactive_route(super::test_sandbox::current_executor()) else {
            return self.validate_vrl_collect_errors(vrl_code).await;
        };
        let outcome = bounded
            .execute_job(super::test_sandbox::Work::ValidateCollect {
                code: vrl_code.to_string(),
            })
            .await?;
        match outcome {
            Ok(super::test_sandbox::Outcome::ValidateCollect(result, errors)) => Ok((result, errors)),
            Ok(_) => Err(VrlValidatorError::ExecutionError(
                "Invalid parser test worker response".into(),
            )),
            Err(bound) => Ok(single_error_result(
                format!("VRL validation stopped: {bound}"),
                Vec::new(),
            )),
        }
    }

    /// Where a bounded validation compiles (NAN-5401): `Some` is the
    /// validator to send it through (worker isolation, deploy-gate budget),
    /// `None` compiles in this process (already inside a worker, or no
    /// worker executable registered).
    pub(crate) fn bounded_route(&self, executor: super::test_sandbox::Executor) -> Option<Self> {
        self.worker_route(executor).map(Self::for_deploy_gate)
    }

    /// [`Self::bounded_route`] for the AI loops: the same routing, but the
    /// interactive budget (NAN-5401).
    pub(crate) fn interactive_route(&self, executor: super::test_sandbox::Executor) -> Option<Self> {
        self.worker_route(executor).map(|mut v| {
            v.budget = super::test_sandbox::Budget::Interactive;
            v
        })
    }

    fn worker_route(&self, executor: super::test_sandbox::Executor) -> Option<Self> {
        use super::test_sandbox::Executor;
        if self.isolation == Isolation::InProcess {
            return None;
        }
        match executor {
            Executor::Worker(_) | Executor::InProcessTestHarness => Some(self.clone()),
            Executor::Unavailable => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn budget(&self) -> super::test_sandbox::Budget {
        self.budget
    }

    /// The parser-test path's validation (NAN-5396): every gate of
    /// [`Self::validate_vrl`] except the compile. Tenant VRL on the test path
    /// compiles only inside the CPU- and memory-bounded parser-test worker,
    /// which reports compile errors exactly as validation would.
    async fn validate_before_test(
        &self,
        vrl_code: &str,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        // NAN-5400: resolving a stored Nano Pipe plan validates it, and that
        // compiles its advanced VRL steps. The worker validates a stored plan
        // in full instead; nothing about it is checked here.
        if is_stored_plan(vrl_code) {
            return Ok(VrlValidationResult {
                valid: true,
                error: None,
                warnings: Vec::new(),
            });
        }
        self.validate_stored(vrl_code, Compile::InTestWorker).await
    }

    /// Full validation of a native plan and its extension, inside the
    /// parser-test worker before it runs them (NAN-5400): the API only parses
    /// a native plan's shape.
    pub(crate) async fn validate_native_test(
        &self,
        plan: &crate::parsers::pipe::Plan,
        extension: Option<&str>,
    ) -> Result<(), String> {
        let verdict = self
            .validate_native_plan(plan, Compile::InThisProcess)
            .await
            .map_err(|error| error.to_string())?;
        if !verdict.valid {
            return Err(verdict.error.unwrap_or_else(|| "Invalid processing plan".into()));
        }
        if let Some(extension) = extension {
            let verdict = self.validate_vrl(extension).await.map_err(|error| error.to_string())?;
            if !verdict.valid {
                return Err(verdict.error.unwrap_or_default());
            }
        }
        Ok(())
    }

    async fn validate_stored(
        &self,
        vrl_code: &str,
        compile: Compile,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        // NAN-4919: a stored Nano Pipe plan is validated as what it deploys.
        match resolve_plan(vrl_code) {
            PlanSource::Plain => self.validate_source(vrl_code, false, compile).await,
            PlanSource::Invalid(message) => Ok(VrlValidationResult {
                valid: false,
                error: Some(message),
                warnings: Vec::new(),
            }),
            PlanSource::Program(program) => self.validate_source(&program, true, compile).await,
            PlanSource::Native(plan) => self.validate_native_plan(&plan, compile).await,
        }
    }

    /// The gates of [`Self::validate_vrl`] over one VRL program. A compiled
    /// processing plan (`compiled_plan`) is embedded in Vector config as a TOML
    /// basic string and its nesting is bounded by the guarded compiler, so the
    /// triple-quote / TOML-header / character-nesting gates that protect
    /// literal-string embedding do not apply; every function and compiler gate
    /// still does.
    async fn validate_source(
        &self,
        vrl_code: &str,
        compiled_plan: bool,
        compile: Compile,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        let mut warnings = Vec::new();

        // Step 1: Check for empty code
        if vrl_code.trim().is_empty() {
            return Ok(VrlValidationResult {
                valid: false,
                error: Some("VRL code cannot be empty".to_string()),
                warnings,
            });
        }

        // Step 2: Check size limits
        if vrl_code.len() > MAX_VRL_SIZE {
            return Ok(VrlValidationResult {
                valid: false,
                error: Some(format!(
                    "VRL code exceeds maximum size of {} bytes (got {} bytes)",
                    MAX_VRL_SIZE,
                    vrl_code.len()
                )),
                warnings,
            });
        }

        // Step 3: Security pattern checks
        let gate_text = plan_gate_text(vrl_code, compiled_plan);
        if let Err(e) = self.check_security_patterns(&gate_text) {
            return Ok(VrlValidationResult {
                valid: false,
                error: Some(e.to_string()),
                warnings,
            });
        }

        // Step 4: Check for suspicious patterns (warnings only)
        if !compiled_plan {
            warnings.extend(self.check_suspicious_patterns(vrl_code));
        }

        // Step 5: Check nesting depth
        if let Err(e) = (!compiled_plan)
            .then(|| self.check_nesting_depth(vrl_code))
            .unwrap_or(Ok(()))
        {
            return Ok(VrlValidationResult {
                valid: false,
                error: Some(e.to_string()),
                warnings,
            });
        }

        // Step 6: bracket syntax belongs to the guarded native compiler.
        // Character counts treat regex/string contents and comments as code
        // and hide the real compiler diagnostics (NAN-4808).

        // Step 7: Check for TOML injection attempts
        if let Err(e) = self.check_toml_injection(&gate_text) {
            return Ok(VrlValidationResult {
                valid: false,
                error: Some(e.to_string()),
                warnings,
            });
        }

        // Step 8: Add helpful warnings
        warnings.extend(self.generate_helpful_warnings(vrl_code));

        // Step 9: Native VRL compilation check (a compiled plan with event
        // metadata read-only, NAN-4919). On the test path the worker compiles
        // (NAN-5396).
        if compile == Compile::InTestWorker {
            return Ok(VrlValidationResult {
                valid: true,
                error: None,
                warnings,
            });
        }
        match self.compile_vrl_as(vrl_code, compiled_plan) {
            Ok(compile_warnings) => {
                warnings.extend(compile_warnings);
            }
            Err(errors) => {
                // Preserve the existing public shape: `error: Option<String>`
                // is a single string with all diagnostics joined. The Vec
                // form is exposed via `validate_vrl_collect_errors` for
                // callers that need to iterate.
                return Ok(VrlValidationResult {
                    valid: false,
                    error: Some(errors.join("\n")),
                    warnings,
                });
            }
        }

        Ok(VrlValidationResult {
            valid: true,
            error: None,
            warnings,
        })
    }

    /// Validate VRL code and return errors as one entry per diagnostic.
    ///
    /// Same checks as [`Self::validate_vrl`], but on compile failure each
    /// VRL diagnostic is returned as a separate `String` rather than
    /// joined into one. Built for the parser-gen retry loop (NAN-641),
    /// which renders a `±5`-line source snippet around each error's
    /// reported line number — joining the diagnostics into one blob
    /// would mean only the first error's line gets a snippet.
    ///
    /// Pre-compile gates (size, security patterns, balanced brackets,
    /// etc.) still produce a single error; they don't go through the VRL
    /// compiler so there's nothing to split. The returned `Vec` will have
    /// one entry in that case.
    pub async fn validate_vrl_collect_errors(
        &self,
        vrl_code: &str,
    ) -> Result<(VrlValidationResult, Vec<String>), VrlValidatorError> {
        // NAN-4919: plans validate as what they deploy (one entry per error).
        let program;
        let (vrl_code, compiled_plan) = match resolve_plan(vrl_code) {
            PlanSource::Plain => (vrl_code, false),
            PlanSource::Invalid(message) => return Ok(single_error_result(message, Vec::new())),
            PlanSource::Native(plan) => {
                let result = self.validate_native_plan(&plan, Compile::InThisProcess).await?;
                let errors = result.error.clone().into_iter().collect();
                return Ok((result, errors));
            }
            PlanSource::Program(compiled) => {
                program = compiled;
                (program.as_str(), true)
            }
        };
        let mut warnings = Vec::new();

        // Steps 1-8 mirror `validate_vrl` — pre-compile gates that produce
        // a single error string each. We collect them as a 1-element Vec
        // so the caller's contract stays uniform.
        if vrl_code.trim().is_empty() {
            let msg = "VRL code cannot be empty".to_string();
            return Ok(single_error_result(msg, warnings));
        }

        if vrl_code.len() > MAX_VRL_SIZE {
            let msg = format!(
                "VRL code exceeds maximum size of {} bytes (got {} bytes)",
                MAX_VRL_SIZE,
                vrl_code.len()
            );
            return Ok(single_error_result(msg, warnings));
        }

        let gate_text = plan_gate_text(vrl_code, compiled_plan);
        if let Err(e) = self.check_security_patterns(&gate_text) {
            return Ok(single_error_result(e.to_string(), warnings));
        }

        if !compiled_plan {
            warnings.extend(self.check_suspicious_patterns(vrl_code));
            if let Err(e) = self.check_nesting_depth(vrl_code) {
                return Ok(single_error_result(e.to_string(), warnings));
            }
        }

        if let Err(e) = self.check_toml_injection(&gate_text) {
            return Ok(single_error_result(e.to_string(), warnings));
        }

        warnings.extend(self.generate_helpful_warnings(vrl_code));

        // Step 9: real compiler — this is where multi-error splitting
        // earns its keep.
        match self.compile_vrl_as(vrl_code, compiled_plan) {
            Ok(compile_warnings) => {
                warnings.extend(compile_warnings);
                Ok((
                    VrlValidationResult {
                        valid: true,
                        error: None,
                        warnings,
                    },
                    Vec::new(),
                ))
            }
            Err(errors) => {
                let joined = errors.join("\n");
                Ok((
                    VrlValidationResult {
                        valid: false,
                        error: Some(joined),
                        warnings,
                    },
                    errors,
                ))
            }
        }
    }

    /// NAN-4919 (port of main 06bee09c5): validate every remap scope and every
    /// native condition / route predicate of a plan with native steps. Each
    /// compiles through the guarded compiler against the parser allowlist.
    /// Compiler-owned native shapes (dedupe signature, combine envelope,
    /// lookup tables) are checked by the deploy guard on the rendered config.
    async fn validate_native_plan(
        &self,
        plan: &crate::parsers::pipe::Plan,
        compile: Compile,
    ) -> Result<VrlValidationResult, VrlValidatorError> {
        use crate::parsers::pipe::{native, Plan, Step};
        let mut segments = plan.segments();
        let mut predicates = Vec::new();
        for step in &plan.steps {
            if !step.enabled || !native::KINDS.contains(&step.kind.as_str()) {
                continue;
            }
            if let Some(condition) = step
                .condition
                .as_ref()
                .filter(|value| !value.trim().is_empty())
            {
                predicates.push(condition.clone());
            }
            match native::parse(step) {
                Ok(native::Native::Route { branches, .. }) => {
                    predicates.extend(branches.into_iter().map(|branch| branch.predicate))
                }
                Ok(native::Native::Lookup(lookup)) => {
                    // The inline lookup remap is compiler-owned but still has
                    // to compile against the allowlist like everything else.
                    let program = lookup.program().map_err(VrlValidatorError::InvalidInput)?;
                    if compile == Compile::InTestWorker {
                        continue;
                    }
                    if let Err(errors) = super::vrl_guard::compile_formatted(
                        &program,
                        &self.registry.functions(),
                    ) {
                        return Ok(VrlValidationResult {
                            valid: false,
                            error: Some(errors.join("\n")),
                            warnings: Vec::new(),
                        });
                    }
                }
                Ok(_) => {}
                Err(message) => {
                    return Ok(VrlValidationResult {
                        valid: false,
                        error: Some(message),
                        warnings: Vec::new(),
                    })
                }
            }
        }
        for (index, predicate) in predicates.into_iter().enumerate() {
            segments.push(Plan {
                version: 2,
                revision: 1,
                steps: vec![Step {
                    id: format!("condition-{index}"),
                    name: "Native condition".into(),
                    kind: "vrl".into(),
                    enabled: true,
                    condition: None,
                    config: serde_json::Map::from_iter([(
                        "code".into(),
                        serde_json::Value::String(format!("if {predicate} {{ . }}")),
                    )]),
                }],
            });
        }
        let mut warnings = vec![
            "Native transform settings are validated. Deploy additionally validates the complete config against the Vector image.".to_string(),
        ];
        if let Err(message) = crate::parsers::pipe::native::deployable(plan) {
            warnings.push(message);
        }
        for segment in segments {
            // Compiles each advanced step on its own, for the clearer refusal.
            let checked = match compile {
                Compile::InThisProcess => segment
                    .steps
                    .iter()
                    .filter(|step| step.enabled)
                    .try_for_each(|step| crate::parsers::pipe::compile_step(step).map(|_| ())),
                Compile::InTestWorker => Ok(()),
            };
            let program = match checked.and_then(|()| segment.program()) {
                Ok(program) => program,
                Err(message) => {
                    return Ok(VrlValidationResult {
                        valid: false,
                        error: Some(message),
                        warnings,
                    })
                }
            };
            let result = self.validate_source(&program, true, compile).await?;
            warnings.extend(result.warnings);
            if !result.valid {
                return Ok(VrlValidationResult {
                    valid: false,
                    error: result.error,
                    warnings,
                });
            }
        }
        Ok(VrlValidationResult {
            valid: true,
            error: None,
            warnings,
        })
    }

    /// NAN-4919: sample tests of a plan with native steps run the same bounded
    /// frozen-batch engine as Pipe preview. Native state starts empty for each
    /// request; it never reads live Vector state.
    async fn test_native_pipe(
        &self,
        plan: crate::parsers::pipe::Plan,
        extension: Option<&str>,
        sample_inputs: &[String],
    ) -> Result<Vec<ParserTestResult>, VrlValidatorError> {
        let start = Instant::now();
        if sample_inputs.len() > 100 || sample_inputs.iter().any(|input| input.len() > 64 * 1024) {
            return Err(VrlValidatorError::InvalidInput(
                "Batch tests accept at most 100 inputs of 64 KiB each".into(),
            ));
        }
        // NAN-5400: the plan and its extension are validated in the worker
        // (the plan's checks compile VRL); an invalid one fails every sample.
        let mut indices = Vec::new();
        let mut inputs = Vec::new();
        let mut results: Vec<_> = sample_inputs
            .iter()
            .enumerate()
            .map(|(index, input)| {
                let error = match serde_json::from_str::<serde_json::Value>(input) {
                    Ok(value) => {
                        indices.push(index);
                        inputs.push(value);
                        None
                    }
                    Err(error) => Some(format!("Invalid JSON input: {error}")),
                };
                ParserTestResult {
                    success: false,
                    input: input.clone(),
                    output: None,
                    error,
                    duration_ms: 0,
                }
            })
            .collect();
        if !inputs.is_empty() {
            // NAN-5040 / NAN-5234: the native batch engine runs tenant VRL
            // too; it gets the same worker process and request budget as the
            // plain-VRL path.
            let rows = match self
                .execute_job(super::test_sandbox::Work::Native {
                    plan,
                    extension: extension.map(str::to_owned),
                    inputs,
                })
                .await?
            {
                Ok(super::test_sandbox::Outcome::Native(Ok(rows))) => rows,
                Ok(super::test_sandbox::Outcome::Native(Err(error))) => vec![
                    super::test_sandbox::NativeRow {
                        outputs: vec![],
                        error: Some(error),
                    };
                    indices.len()
                ],
                Ok(_) => {
                    return Err(VrlValidatorError::ExecutionError(
                        "Invalid parser test worker response".into(),
                    ))
                }
                Err(bound) => vec![
                    super::test_sandbox::NativeRow {
                        outputs: vec![],
                        error: Some(bound),
                    };
                    indices.len()
                ],
            };
            for (index, row) in indices.into_iter().zip(rows) {
                results[index].success = row.error.is_none();
                results[index].error = row.error;
                results[index].output = Some(if row.outputs.len() == 1 {
                    row.outputs.into_iter().next().unwrap_or_default()
                } else {
                    serde_json::Value::Array(row.outputs)
                });
            }
        }
        for result in &mut results {
            result.duration_ms = start.elapsed().as_millis() as u64;
        }
        Ok(results)
    }

    /// Compile VRL code using the native VRL compiler
    ///
    /// Returns `Ok(warnings)` on success, `Err(errors)` on failure where
    /// `errors` is one formatted block per diagnostic. Callers that need a
    /// single string can `.join("\n")`; callers that need to attach
    /// per-error context (line snippets, etc.) can iterate. Splitting at
    /// the diagnostic boundary is the whole point of NAN-641 — the LLM
    /// retry loop renders each error's source snippet independently, and
    /// joining + re-splitting downstream is fragile because codespan
    /// output is multi-line per diagnostic.
    fn compile_vrl_as(
        &self,
        vrl_code: &str,
        metadata_read_only: bool,
    ) -> Result<Vec<String>, Vec<String>> {
        use vrl::diagnostic::Formatter;

        let fns = self.registry.functions();

        // NAN-3494: the size/nesting/type-work guard and the large-stack
        // compile. Errors stay one formatted block per diagnostic, so callers
        // can render per-error context (NAN-641).
        let result = if metadata_read_only {
            super::vrl_guard::compile_metadata_read_only(vrl_code, &fns)
                .map_err(|e| e.messages(vrl_code))?
        } else {
            let compiled = super::vrl_guard::compile_formatted(vrl_code, &fns)?;
            if self.registry == super::vrl_functions::VrlRegistry::Parser {
                super::vrl_verdict_memo::record_parser_compile(vrl_code);
            }
            compiled
        };
        Ok(result
            .warnings
            .into_iter()
            .map(|warning| format!("VRL warning: {}", Formatter::new(vrl_code, warning)))
            .collect())
    }

    /// Check for dangerous security patterns
    fn check_security_patterns(&self, vrl_code: &str) -> Result<(), VrlValidatorError> {
        // Check simple dangerous patterns (like triple quotes)
        let checked = without_regex_null_escapes(vrl_code);
        for (pattern, description) in DANGEROUS_PATTERNS {
            if checked.contains(pattern) {
                return Err(VrlValidatorError::SecurityViolation(format!(
                    "VRL contains forbidden pattern '{}': {}",
                    pattern, description
                )));
            }
        }

        // Check dangerous function patterns (with parentheses to avoid false positives)
        // This prevents blocking legitimate field names like "Execution", "SystemTime"
        let vrl_lower = vrl_code.to_lowercase();
        for (pattern, description) in DANGEROUS_FUNCTION_PATTERNS {
            if vrl_lower.contains(pattern) {
                return Err(VrlValidatorError::SecurityViolation(format!(
                    "VRL contains forbidden function call '{}': {}",
                    pattern.trim_end_matches('(').trim_end_matches('!'),
                    description
                )));
            }
        }
        Ok(())
    }

    /// Check for suspicious patterns and return warnings
    fn check_suspicious_patterns(&self, vrl_code: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        for (pattern, description) in SUSPICIOUS_PATTERNS {
            let matched = if *pattern == "\\x" {
                // Single-quoted VRL raw regex literals (`r'...'`) must encode a literal
                // apostrophe as `\x27`; Etch emits `r'=\x27([^\x27]*)\x27'` for KV/auditd
                // parsing. Ignore benign `\x27` while still flagging any other `\x` escape.
                vrl_code.replace("\\x27", "").contains("\\x")
            } else {
                vrl_code.contains(pattern)
            };
            if matched {
                warnings.push(format!("Warning: {}", description));
            }
        }
        warnings
    }

    /// Check nesting depth to prevent stack overflow
    fn check_nesting_depth(&self, vrl_code: &str) -> Result<(), VrlValidatorError> {
        let mut max_depth = 0i32;
        let mut current_depth = 0i32;

        for c in vrl_code.chars() {
            match c {
                '{' | '(' | '[' => {
                    current_depth += 1;
                    max_depth = max_depth.max(current_depth);
                }
                '}' | ')' | ']' => {
                    current_depth = (current_depth - 1).max(0);
                }
                _ => {}
            }
        }

        if max_depth > MAX_NESTING_DEPTH {
            return Err(VrlValidatorError::SyntaxError(format!(
                "VRL code has excessive nesting depth ({} levels, max {})",
                max_depth, MAX_NESTING_DEPTH
            )));
        }

        Ok(())
    }

    /// Check for TOML injection attempts
    fn check_toml_injection(&self, vrl_code: &str) -> Result<(), VrlValidatorError> {
        // Check for TOML section headers
        let toml_section_pattern = regex::Regex::new(r"^\s*\[[\w\._]+\]").unwrap();
        for line in vrl_code.lines() {
            if toml_section_pattern.is_match(line) {
                return Err(VrlValidatorError::SecurityViolation(
                    "VRL code cannot contain TOML section headers (potential config injection)"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Generate helpful warnings for common issues
    fn generate_helpful_warnings(&self, vrl_code: &str) -> Vec<String> {
        let mut warnings = Vec::new();

        // Check for field access
        if !vrl_code.contains('.') {
            warnings.push("VRL code doesn't appear to access any fields".to_string());
        }

        // Check for timestamp handling
        if !vrl_code.contains("timestamp") && !vrl_code.contains("now()") {
            warnings.push("Consider adding timestamp handling".to_string());
        }

        // Check for error handling with parse functions
        if vrl_code.contains("parse_") && !vrl_code.contains("err") && !vrl_code.contains("!") {
            warnings.push(
                "Consider adding error handling for parse functions (use ! suffix or handle err)"
                    .to_string(),
            );
        }

        // Note: E651 (unnecessary error coalescing) is enforced authoritatively by the
        // VRL 0.38 type-checked compiler in `compile_vrl_as()` (Step 9) rather than a
        // regex heuristic — functions like `to_string(any)` and `downcase(any)` ARE
        // fallible on dynamic `any` values and require `??`, so regex checks produce
        // false-positive warnings on valid parsers (NAN-6432).

        warnings
    }

    /// Test VRL code against sample input
    ///
    /// Compiles and executes the VRL code against the provided sample input,
    /// returning the transformed output or an error.
    pub async fn test_vrl(
        &self,
        vrl_code: &str,
        sample_input: &str,
    ) -> Result<ParserTestResult, VrlValidatorError> {
        if let Some(plan) = native_plan_shape(vrl_code) {
            let mut rows = self
                .test_native_pipe(plan, None, &[sample_input.to_string()])
                .await?;
            return rows
                .pop()
                .ok_or_else(|| VrlValidatorError::ExecutionError("no result".into()));
        }
        exec_bounds::check_samples(&[sample_input])?;
        let start = Instant::now();

        // First validate the VRL code (the stored form: plan-aware gates). The
        // compile runs in the worker, which resolves the stored form itself.
        let validation = self.validate_before_test(vrl_code).await?;
        if !validation.valid {
            return Ok(ParserTestResult {
                success: false,
                input: sample_input.to_string(),
                output: None,
                error: validation.error,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        // Validate that sample input is valid JSON
        let input_json: serde_json::Value = match serde_json::from_str(sample_input) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ParserTestResult {
                    success: false,
                    input: sample_input.to_string(),
                    output: None,
                    error: Some(format!("Invalid JSON input: {}", e)),
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        };

        // Execute in a resource-limited worker process under a time budget
        // (NAN-5040, NAN-5234).
        let executed = match self
            .execute_job(super::test_sandbox::Work::Each {
                code: vrl_code.to_string(),
                inputs: vec![input_json],
            })
            .await?
        {
            Ok(super::test_sandbox::Outcome::Each(Ok(mut rows))) => rows
                .pop()
                .unwrap_or_else(|| Err("no result".to_string())),
            // A compile error reads as the validation error it replaces.
            Ok(super::test_sandbox::Outcome::Each(Err(compile_error))) => {
                return Ok(ParserTestResult {
                    success: false,
                    input: sample_input.to_string(),
                    output: None,
                    error: Some(compile_error),
                    duration_ms: start.elapsed().as_millis() as u64,
                })
            }
            Ok(_) => Err("Invalid parser test worker response".to_string()),
            Err(bound) => Err(bound),
        };
        match executed {
            Ok(output) => Ok(ParserTestResult {
                success: true,
                input: sample_input.to_string(),
                output: Some(output),
                error: None,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
            Err(e) => Ok(ParserTestResult {
                success: false,
                input: sample_input.to_string(),
                output: None,
                error: Some(format!("Execution error: {}", e)),
                duration_ms: start.elapsed().as_millis() as u64,
            }),
        }
    }

    /// Test one VRL program against multiple sample inputs.
    ///
    /// The live parser editor fetches several events at once. Compiling the
    /// same parser separately for every event made that request scale with
    /// `events × parser versions`; this validates and compiles each distinct
    /// parser once, then reuses the immutable program for every input.
    pub async fn test_vrl_batch(
        &self,
        vrl_code: &str,
        sample_inputs: &[String],
    ) -> Result<Vec<ParserTestResult>, VrlValidatorError> {
        if let Some(plan) = native_plan_shape(vrl_code) {
            return self.test_native_pipe(plan, None, sample_inputs).await;
        }
        exec_bounds::check_samples(sample_inputs)?;
        // Validation below sees the stored form (plan-aware gates); the
        // worker resolves it and compiles (NAN-5396).
        let start = Instant::now();

        let validation = self.validate_before_test(vrl_code).await?;
        if !validation.valid {
            return Ok(sample_inputs
                .iter()
                .map(|sample_input| ParserTestResult {
                    success: false,
                    input: sample_input.clone(),
                    output: None,
                    error: validation.error.clone(),
                    duration_ms: start.elapsed().as_millis() as u64,
                })
                .collect());
        }

        // NAN-5040 / NAN-5234: every sample runs in ONE resource-limited
        // worker under ONE request budget, so a slow program cannot multiply
        // its cost by the sample count. Invalid JSON samples never leave this
        // process.
        let mut results: Vec<ParserTestResult> = Vec::with_capacity(sample_inputs.len());
        let mut indices = Vec::new();
        let mut inputs = Vec::new();
        for (index, sample_input) in sample_inputs.iter().enumerate() {
            let error = match serde_json::from_str::<serde_json::Value>(sample_input) {
                Ok(value) => {
                    indices.push(index);
                    inputs.push(value);
                    None
                }
                Err(error) => Some(format!("Invalid JSON input: {}", error)),
            };
            results.push(ParserTestResult {
                success: false,
                input: sample_input.clone(),
                output: None,
                error,
                duration_ms: 0,
            });
        }
        if !inputs.is_empty() {
            let rows = match self
                .execute_job(super::test_sandbox::Work::Each {
                    code: vrl_code.to_string(),
                    inputs,
                })
                .await?
            {
                Ok(super::test_sandbox::Outcome::Each(Ok(rows))) => rows,
                // A compile error fails every sample, as the validation error
                // it replaces did.
                Ok(super::test_sandbox::Outcome::Each(Err(compile_error))) => {
                    return Ok(sample_inputs
                        .iter()
                        .map(|sample_input| ParserTestResult {
                            success: false,
                            input: sample_input.clone(),
                            output: None,
                            error: Some(compile_error.clone()),
                            duration_ms: start.elapsed().as_millis() as u64,
                        })
                        .collect())
                }
                Ok(_) => {
                    return Err(VrlValidatorError::ExecutionError(
                        "Invalid parser test worker response".into(),
                    ))
                }
                Err(bound) => vec![Err(bound); indices.len()],
            };
            for (index, row) in indices.into_iter().zip(rows) {
                let result = &mut results[index];
                match row {
                    Ok(output) => {
                        result.success = true;
                        result.output = Some(output);
                    }
                    Err(error) => result.error = Some(format!("Execution error: {}", error)),
                }
            }
        }
        for result in &mut results {
            result.duration_ms = start.elapsed().as_millis() as u64;
        }
        Ok(results)
    }

    /// Test a chain of VRL stages against sample input (NAN-874).
    ///
    /// Each stage runs sequentially: output of stage N becomes input to stage N+1.
    /// This mirrors the production pipeline where an extension transform runs
    /// after the parser's `_parse` transform and feeds its output into `_output`.
    ///
    /// Empty / blank stages are skipped (treated as passthrough), which lets the
    /// caller pass `[parser_vrl, extension_vrl]` even when one of them is empty
    /// (e.g. an extension on a stub log_source with no OOTB parser).
    ///
    /// If any stage fails validation, the chain short-circuits with that stage's
    /// error message prefixed with `stage {i}:` so the UI can point at the
    /// offending transform.
    pub async fn test_vrl_chain(
        &self,
        vrl_stages: &[&str],
        sample_input: &str,
    ) -> Result<ParserTestResult, VrlValidatorError> {
        // NAN-4919: a native plan runs as one batch stage plus at most one
        // separate source extension, exactly as it deploys.
        let nonblank: Vec<&str> = vrl_stages
            .iter()
            .copied()
            .filter(|stage| !stage.trim().is_empty())
            .collect();
        if let Some(plan) = nonblank.first().and_then(|s| native_plan_shape(s)) {
            if nonblank.len() > 2 {
                return Err(VrlValidatorError::InvalidInput(
                    "A processing plan accepts one separate source extension".into(),
                ));
            }
            let input = if serde_json::from_str::<serde_json::Value>(sample_input).is_ok() {
                sample_input.to_string()
            } else {
                serde_json::json!({ "message": sample_input }).to_string()
            };
            let mut rows = self
                .test_native_pipe(plan, nonblank.get(1).copied(), &[input])
                .await?;
            return rows
                .pop()
                .ok_or_else(|| VrlValidatorError::ExecutionError("no result".into()));
        }
        exec_bounds::check_samples(&[sample_input])?;
        let start = Instant::now();

        // Filter out blank stages — they're no-ops in the chain.
        let stages: Vec<(usize, &str)> = vrl_stages
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.trim().is_empty())
            .map(|(i, s)| (i, *s))
            .collect();

        if stages.is_empty() {
            // Nothing to run — return the input unchanged as a successful no-op.
            let parsed = serde_json::from_str::<serde_json::Value>(sample_input)
                .unwrap_or_else(|_| serde_json::Value::String(sample_input.to_string()));
            return Ok(ParserTestResult {
                success: true,
                input: sample_input.to_string(),
                output: Some(parsed),
                error: None,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        // Validate every stage upfront — we don't want to leak partial state on a
        // downstream syntax error.
        for (idx, vrl) in &stages {
            let validation = self.validate_before_test(vrl).await?;
            if !validation.valid {
                return Ok(ParserTestResult {
                    success: false,
                    input: sample_input.to_string(),
                    output: None,
                    error: Some(format!(
                        "stage {}: {}",
                        idx,
                        validation.error.unwrap_or_else(|| "validation failed".into())
                    )),
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        }

        // Parse the sample as JSON; if it isn't JSON, fall through with the raw
        // string as `.message` — same forgiving behavior the Vector pipeline has.
        let current: serde_json::Value = match serde_json::from_str(sample_input) {
            Ok(v) => v,
            Err(_) => serde_json::json!({ "message": sample_input }),
        };

        // Every stage compiles and executes in one resource-limited worker
        // under one request budget (NAN-5040, NAN-5234).
        let work = super::test_sandbox::Work::Chain {
            stages: stages
                .iter()
                .map(|(idx, vrl)| (*idx, vrl.to_string()))
                .collect(),
            input: current,
        };
        let executed = match self.execute_job(work).await? {
            Ok(super::test_sandbox::Outcome::Chain(result)) => result,
            Ok(_) => Err("Invalid parser test worker response".to_string()),
            Err(bound) => Err(bound),
        };

        match executed {
            Ok(current) => Ok(ParserTestResult {
                success: true,
                input: sample_input.to_string(),
                output: Some(current),
                error: None,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
            Err(error) => Ok(ParserTestResult {
                success: false,
                input: sample_input.to_string(),
                output: None,
                error: Some(error),
                duration_ms: start.elapsed().as_millis() as u64,
            }),
        }
    }

    /// Compile an executable VRL program against this validator's registry
    /// (unit tests of the execution bounds; service code compiles inside the
    /// parser-test worker, [`super::test_sandbox::execute`]).
    #[cfg(test)]
    fn compile_program(&self, vrl_code: &str) -> Result<vrl::compiler::Program, String> {
        let fns = self.registry.functions();
        super::vrl_guard::compile_formatted(vrl_code, &fns)
            .map(|result| result.program)
            .map_err(|errors| errors.join("\n"))
    }
}

// =============================================================================
// NAN-1150: deploy-time encoding-contract guard for enrichment parsers
// =============================================================================

/// Deploy-time encoding-contract guard, dispatched on `enrich_kind` — each
/// enrichment kind writes a different target table with its own invariants.
/// Runs the parser's `normalize_vrl` against representative records and returns
/// `Err(reason)` if it would emit a row that violates the contract, so a
/// malformed parser is rejected BEFORE Vector reloads (the NAN-1120 halt class).
///
/// This runs the program in the calling process, for at most
/// [`exec_bounds::TEST_EXECUTION_BUDGET`]. Service code uses
/// [`check_enrichment_encoding_contract`], which runs it in a worker process
/// (NAN-6314).
pub fn validate_enrichment_encoding_contract(
    enrich_kind: &str,
    normalize_vrl: &str,
) -> Result<(), String> {
    validate_enrichment_contract_phased(enrich_kind, normalize_vrl, || {})
}

/// [`validate_enrichment_encoding_contract`] in a resource-limited worker
/// process under the deploy gate budget (NAN-6314, f085).
pub async fn check_enrichment_encoding_contract(
    enrich_kind: &str,
    normalize_vrl: &str,
) -> Result<(), String> {
    use super::test_sandbox::{Outcome, Work};
    let work = Work::EnrichmentContract {
        kind: enrich_kind.to_string(),
        code: normalize_vrl.to_string(),
    };
    match VrlValidator::for_enrichment().for_deploy_gate().execute_job(work).await {
        Ok(Ok(Outcome::EnrichmentContract(verdict))) => verdict,
        Ok(Ok(_)) => Err("Invalid parser test worker response".to_string()),
        Ok(Err(bound)) => Err(bound),
        Err(error) => Err(error.to_string()),
    }
}

/// The contract check, calling `on_compiled` between compiling and running.
pub(super) fn validate_enrichment_contract_phased(
    enrich_kind: &str,
    normalize_vrl: &str,
    on_compiled: impl FnOnce(),
) -> Result<(), String> {
    let compiled = CompiledNormalizer::compile(normalize_vrl);
    on_compiled();
    let mut program = ContractProgram {
        compiled,
        budget: exec_bounds::ExecutionBudget::new(exec_bounds::TEST_EXECUTION_BUDGET),
    };
    let verdict = match enrich_kind {
        "identity" => validate_identity_contract(&mut program),
        "ip_context" => validate_ip_context_contract(&mut program),
        // A kind we don't yet have a target schema for: can't assert fields we
        // don't know, but the VRL must still compile + run on a record without
        // erroring (catches syntax / runtime breakage at deploy).
        _ => validate_compiles_and_runs(&mut program),
    };
    // A program stopped by the budget did not abort on the record, so it must
    // not pass the checks that expect an abort.
    if program.budget.is_exhausted() {
        return Err(program.budget.exhausted_message());
    }
    verdict
}

/// A normalize program and the one time budget all its contract records share.
struct ContractProgram {
    compiled: Result<CompiledNormalizer, String>,
    budget: exec_bounds::ExecutionBudget,
}

impl ContractProgram {
    /// The transformed record, or an error string, which includes the `abort`
    /// path and a compile error.
    ///
    /// NAN-1163: the negative-path samples trip the program's
    /// `log("... dead-lettering", level: "warn")` guard before it aborts, which
    /// is the PASSING outcome, so its log output is dropped here.
    fn run(&mut self, input: &serde_json::Value) -> Result<serde_json::Value, String> {
        let compiled = self.compiled.as_ref().map_err(Clone::clone)?;
        compiled.resolve(
            input,
            tracing::subscriber::NoSubscriber::default(),
            &mut self.budget,
        )
    }
}

/// `user_registry` (identity) contract (NAN-1123): `external_id` required
/// (record with none must abort, not emit an empty id), `version` a non-zero
/// integer-ms, `last_synced_at` formatted `%Y-%m-%d %H:%M:%S%.3f`,
/// `account_status ∈ {active,disabled,deleted,anonymized}`, `groups` an Array —
/// verified on a valid AND a type-corrupt record (the VRL must sanitise).
fn validate_identity_contract(program: &mut ContractProgram) -> Result<(), String> {
    // A generic identity-shaped record carrying every common external_id source
    // key (`.external_id` AD, `.id` Graph/Okta/Google, `.Worker_ID` Workday) so
    // any provider parser extracts an id and runs its full envelope.
    let valid = serde_json::json!({
        "external_id": "ENC_CONTRACT_1", "id": "ENC_CONTRACT_1", "Worker_ID": "ENC_CONTRACT_1",
        "userPrincipalName": "u@example.com", "primaryEmail": "u@example.com",
        "profile": { "login": "u@example.com" },
        "account_enabled": true, "status": "ACTIVE", "Active_Status": "Active"
    });
    let out = program.run(&valid)
        .map_err(|e| format!("normalize VRL failed on a valid record: {e}"))?;
    assert_user_registry_contract(&out, "valid record")?;

    // Type-corrupt: the VRL must SANITISE these, not pass them through.
    let mut corrupt = valid.clone();
    corrupt["version"] = serde_json::json!("not-a-number");
    corrupt["groups"] = serde_json::json!("not-an-array");
    corrupt["account_status"] = serde_json::json!("DEFINITELY_NOT_VALID");
    corrupt["account_enabled"] = serde_json::json!("maybe");
    let out = program.run(&corrupt).map_err(|e| {
        format!("normalize VRL errored on a type-corrupt record (it must sanitise, not fail): {e}")
    })?;
    assert_user_registry_contract(&out, "type-corrupt record")?;

    // Missing external_id: the parser MUST reject (abort), not emit an empty id.
    let missing = serde_json::json!({ "username": "no-id", "account_enabled": true });
    match program.run(&missing) {
        Err(_) => Ok(()), // aborted — correct (record dead-letters)
        Ok(out) => {
            let ext = out.get("external_id").and_then(|v| v.as_str()).unwrap_or("");
            if ext.is_empty() {
                Err("normalize VRL emitted a row with empty external_id instead of \
                     aborting — external_id is required (NAN-1123)"
                    .to_string())
            } else {
                Err(format!(
                    "normalize VRL invented an external_id ({ext:?}) for a record that had none \
                     — it must abort on missing external_id"
                ))
            }
        }
    }
}

/// `ip_enrichments` (ip_context, NAN-1137) contract: `network` required + a
/// valid CIDR (record with none/invalid must abort — never a `0.0.0.0/0`
/// default), `source_id` non-empty, `updated_at` formatted `%Y-%m-%d
/// %H:%M:%S%.3f` and NOT far-future (it's the ReplacingMergeTree version AND
/// the dict argMax key — a far-future value permanently wins, NAN-1137),
/// `deleted ∈ {0,1}`. Verified on a valid AND a type-corrupt record.
fn validate_ip_context_contract(program: &mut ContractProgram) -> Result<(), String> {
    let valid = serde_json::json!({
        "network": "203.0.113.0/24", "source_id": "greynoise",
        "country": "US", "asn": "AS64496", "as_name": "Example", "deleted": 0
    });
    let out = program.run(&valid)
        .map_err(|e| format!("normalize VRL failed on a valid ip_context record: {e}"))?;
    assert_ip_context_contract(&out, "valid record")?;

    // Type-corrupt: must sanitise (not propagate), not error.
    let mut corrupt = valid.clone();
    corrupt["updated_at"] = serde_json::json!("garbage-not-a-timestamp");
    corrupt["deleted"] = serde_json::json!("maybe");
    let out = program.run(&corrupt).map_err(|e| {
        format!("normalize VRL errored on a type-corrupt ip_context record (must sanitise): {e}")
    })?;
    assert_ip_context_contract(&out, "type-corrupt record")?;

    // Missing/invalid network: the parser MUST reject (abort), not emit a row
    // with an empty or garbage CIDR (a bad CIDR poisons the IP_TRIE dict).
    for bad in [serde_json::json!({ "source_id": "x" }), serde_json::json!({ "network": "not-a-cidr", "source_id": "x" })] {
        match program.run(&bad) {
            Err(_) => {} // aborted — correct
            Ok(out) => {
                let net = out.get("network").and_then(|v| v.as_str()).unwrap_or("");
                if !is_cidr(net) {
                    return Err(format!(
                        "ip_context normalize emitted network {net:?} (not a valid CIDR) instead \
                         of aborting — network must be a validated CIDR (NAN-1137)"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn assert_ip_context_contract(out: &serde_json::Value, ctx: &str) -> Result<(), String> {
    let obj = out
        .as_object()
        .ok_or_else(|| format!("{ctx}: normalize output is not a JSON object"))?;
    let network = obj.get("network").and_then(|v| v.as_str()).unwrap_or("");
    if !is_cidr(network) {
        return Err(format!("{ctx}: network {network:?} is not a valid CIDR"));
    }
    let source_id = obj.get("source_id").and_then(|v| v.as_str()).unwrap_or("");
    if source_id.is_empty() {
        return Err(format!("{ctx}: source_id is missing or empty (the feed discriminator)"));
    }
    let updated_at = obj.get("updated_at").and_then(|v| v.as_str()).unwrap_or("");
    if !last_synced_at_well_formed(updated_at) {
        return Err(format!(
            "{ctx}: updated_at must be formatted '%Y-%m-%d %H:%M:%S%.3f', got {updated_at:?}"
        ));
    }
    // Never far-future: updated_at is the version + dict argMax key (NAN-1137).
    if updated_at.as_bytes().first() == Some(&b'9') {
        return Err(format!(
            "{ctx}: updated_at {updated_at:?} is far-future — it would permanently win the \
             ReplacingMergeTree/dict argMax and bury real updates (NAN-1137)"
        ));
    }
    match obj.get("deleted") {
        Some(d) if d.as_u64() == Some(0) || d.as_u64() == Some(1) => {}
        other => return Err(format!("{ctx}: deleted must be 0 or 1, got {other:?}")),
    }
    Ok(())
}

/// Minimal CIDR check: `<ip>/<prefix>` with a parseable IP and numeric prefix.
fn is_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((ip, prefix)) => {
            ip.parse::<std::net::IpAddr>().is_ok() && prefix.parse::<u8>().is_ok()
        }
        None => false,
    }
}

/// Fallback for kinds without a known target schema: the VRL must compile and
/// run on a representative record without erroring, and emit a JSON object.
fn validate_compiles_and_runs(program: &mut ContractProgram) -> Result<(), String> {
    let sample = serde_json::json!({
        "external_id": "X", "id": "X", "network": "203.0.113.0/24", "source_id": "x"
    });
    let out = program.run(&sample)
        .map_err(|e| format!("normalize VRL failed to compile/run: {e}"))?;
    if !out.is_object() {
        return Err("normalize VRL output is not a JSON object".to_string());
    }
    Ok(())
}

/// Assert one normalize output row meets the `user_registry` encoding contract.
fn assert_user_registry_contract(out: &serde_json::Value, ctx: &str) -> Result<(), String> {
    let obj = out
        .as_object()
        .ok_or_else(|| format!("{ctx}: normalize output is not a JSON object"))?;

    let ext = obj.get("external_id").and_then(|v| v.as_str()).unwrap_or("");
    if ext.is_empty() {
        return Err(format!("{ctx}: external_id is missing or empty"));
    }
    // version: integer-ms, non-zero (NAN-1123 — never 0, never a float/string).
    let version = obj
        .get("version")
        .ok_or_else(|| format!("{ctx}: version is missing"))?;
    let v = version
        .as_i64()
        .or_else(|| version.as_u64().map(|u| u as i64))
        .ok_or_else(|| {
            format!("{ctx}: version must be an integer-ms timestamp, got {version} (NAN-1123)")
        })?;
    if v <= 0 {
        return Err(format!("{ctx}: version must be a non-zero integer-ms timestamp, got {v}"));
    }
    // last_synced_at: "YYYY-MM-DD HH:MM:SS.mmm"
    let lsa = obj.get("last_synced_at").and_then(|v| v.as_str()).unwrap_or("");
    if !last_synced_at_well_formed(lsa) {
        return Err(format!(
            "{ctx}: last_synced_at must be formatted '%Y-%m-%d %H:%M:%S%.3f', got {lsa:?}"
        ));
    }
    // account_status enum.
    let status = obj.get("account_status").and_then(|v| v.as_str()).unwrap_or("");
    if !["active", "disabled", "deleted", "anonymized"].contains(&status) {
        return Err(format!(
            "{ctx}: account_status {status:?} not in {{active,disabled,deleted,anonymized}}"
        ));
    }
    // groups must be an Array (the CH column is Array(String)).
    if !obj.get("groups").map(|g| g.is_array()).unwrap_or(false) {
        return Err(format!("{ctx}: groups must be an array"));
    }
    Ok(())
}

fn last_synced_at_well_formed(s: &str) -> bool {
    // %Y-%m-%d %H:%M:%S%.3f — exact width, digits + separators.
    let b = s.as_bytes();
    if b.len() != 23 {
        return false;
    }
    let digit = |i: usize| b[i].is_ascii_digit();
    (0..4).all(digit)
        && b[4] == b'-'
        && digit(5) && digit(6)
        && b[7] == b'-'
        && digit(8) && digit(9)
        && b[10] == b' '
        && digit(11) && digit(12)
        && b[13] == b':'
        && digit(14) && digit(15)
        && b[16] == b':'
        && digit(17) && digit(18)
        && b[19] == b'.'
        && digit(20) && digit(21) && digit(22)
}

/// NAN-3483: an enrichment normalize program compiled once and run over every
/// record an identity pull is about to emit. The sync uses it to count, before
/// emission, the records the lane's `enrichment_normalize_<source>` transform
/// would dead-letter, so a sync can no longer report `completed` while Vector
/// silently drops every record.
///
/// It runs in the calling process: only for the built-in programs, and inside a
/// worker. An imported program goes through [`IsolatedNormalizer`].
pub struct CompiledNormalizer {
    program: vrl::compiler::Program,
}

impl std::fmt::Debug for CompiledNormalizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledNormalizer").finish_non_exhaustive()
    }
}

impl CompiledNormalizer {
    /// Compile with the same (security-filtered) enrichment function set the
    /// lane is validated against.
    pub fn compile(vrl_code: &str) -> Result<Self, String> {
        let fns = VrlRegistry::Enrichment.functions();
        let result = super::vrl_guard::compile(vrl_code, &fns).map_err(|e| e.render(vrl_code))?;
        Ok(Self {
            program: result.program,
        })
    }

    /// Run the program on one record. `Err` is the dead-letter reason: the
    /// message the VRL logged before it aborted (e.g. "nano_enrich okta
    /// identity record missing id; dead-lettering") when it logged one, else
    /// the runtime error.
    pub fn run(&self, input: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut budget = exec_bounds::ExecutionBudget::new(exec_bounds::TEST_EXECUTION_BUDGET);
        // No subscriber, so the lane's `log(... dead-lettering)` guard doesn't
        // flood the api log.
        self.resolve(input, tracing::subscriber::NoSubscriber::default(), &mut budget)
            .map_err(|error| self.explain(input, error, &mut budget))
    }

    /// Why `input` was rejected: re-run it with a subscriber that keeps the
    /// first message the VRL logged.
    fn explain(
        &self,
        input: &serde_json::Value,
        error: String,
        budget: &mut exec_bounds::ExecutionBudget,
    ) -> String {
        use tracing_subscriber::layer::SubscriberExt;
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let subscriber = tracing_subscriber::registry().with(FirstLoggedMessage(captured.clone()));
        let _ = self.resolve(input, subscriber, budget);
        let message = captured.lock().ok().and_then(|mut slot| slot.take());
        message.unwrap_or(error)
    }

    /// Count the records the program aborts on, with the first reason. `Err`
    /// when the whole page does not fit into one execution budget.
    pub(super) fn check_page(
        &self,
        records: &[serde_json::Value],
    ) -> Result<NormalizerCheck, String> {
        let mut budget = exec_bounds::ExecutionBudget::new(exec_bounds::TEST_EXECUTION_BUDGET);
        let mut check = NormalizerCheck::default();
        for record in records {
            let resolved =
                self.resolve(record, tracing::subscriber::NoSubscriber::default(), &mut budget);
            if let Err(error) = resolved {
                check.rejected += 1;
                // Only the first rejection pays for the explained re-run.
                if check.first_reason.is_none() {
                    check.first_reason = Some(self.explain(record, error, &mut budget));
                }
            }
            if budget.is_exhausted() {
                return Err(budget.exhausted_message());
            }
        }
        Ok(check)
    }

    fn resolve<S>(
        &self,
        input: &serde_json::Value,
        subscriber: S,
        budget: &mut exec_bounds::ExecutionBudget,
    ) -> Result<serde_json::Value, String>
    where
        S: tracing::Subscriber + Send + Sync + 'static,
    {
        use vrl::compiler::TargetValue;
        use vrl::value::{Secrets, Value};
        let mut target = TargetValue {
            value: json_to_vrl_value(input),
            metadata: Value::Object(BTreeMap::new()),
            secrets: Secrets::default(),
        };
        let timezone = vrl::compiler::TimeZone::Local;
        let mut runtime = vrl::compiler::runtime::Runtime::default();
        let resolved = tracing::subscriber::with_default(subscriber, || {
            runtime.resolve_with_control(&mut target, &self.program, &timezone, budget)
        });
        match resolved {
            Ok(_) => Ok(vrl_value_to_json(&target.value)),
            Err(e) => Err(format!("VRL runtime error/abort: {e}")),
        }
    }
}

#[async_trait::async_trait]
impl IdentityNormalizer for CompiledNormalizer {
    async fn check(&self, records: &[serde_json::Value]) -> Result<NormalizerCheck, String> {
        self.check_page(records)
    }
}

/// An imported normalize program. Every page compiles and runs in a
/// resource-limited worker process, never in the API process (NAN-6314).
#[derive(Debug)]
struct IsolatedNormalizer {
    code: String,
}

/// Text of the records in one worker job.
const NORMALIZE_JOB_BYTES: usize = 4 * 1024 * 1024;

impl IsolatedNormalizer {
    async fn run_job(&self, inputs: Vec<serde_json::Value>) -> Result<NormalizerCheck, String> {
        use super::test_sandbox::{Outcome, Work};
        let work = Work::NormalizeCheck {
            code: self.code.clone(),
            inputs,
        };
        match VrlValidator::for_enrichment().for_deploy_gate().execute_job(work).await {
            Ok(Ok(Outcome::NormalizeCheck(check))) => check,
            Ok(Ok(_)) => Err("Invalid parser test worker response".to_string()),
            Ok(Err(bound)) => Err(bound),
            Err(error) => Err(error.to_string()),
        }
    }
}

#[async_trait::async_trait]
impl IdentityNormalizer for IsolatedNormalizer {
    async fn check(&self, records: &[serde_json::Value]) -> Result<NormalizerCheck, String> {
        let mut total = NormalizerCheck::default();
        let mut rest = records;
        while !rest.is_empty() {
            let mut bytes = 0;
            let fits = rest
                .iter()
                .take(super::test_sandbox::MAX_NORMALIZE_RECORDS)
                .take_while(|record| {
                    bytes += record.to_string().len();
                    bytes <= NORMALIZE_JOB_BYTES
                })
                .count();
            let (page, after) = rest.split_at(fits.max(1));
            let check = self.run_job(page.to_vec()).await?;
            total.rejected += check.rejected;
            total.first_reason = total.first_reason.or(check.first_reason);
            rest = after;
        }
        Ok(total)
    }
}

/// VRL-backed [`nanosiem_core::identity::gate::IdentityNormalizerCompiler`]
/// injected into `IdentitySyncService` by `nanosiem-api` (NAN-6171).
#[derive(Debug, Default, Clone, Copy)]
pub struct VrlIdentityNormalizerCompiler;

#[async_trait::async_trait]
impl nanosiem_core::identity::gate::IdentityNormalizerCompiler for VrlIdentityNormalizerCompiler {
    async fn compile(
        &self,
        normalize_vrl: &str,
        origin: &NormalizerOrigin,
    ) -> Result<Box<dyn IdentityNormalizer>, String> {
        match origin {
            NormalizerOrigin::Builtin => Ok(Box::new(CompiledNormalizer::compile(normalize_vrl)?)),
            NormalizerOrigin::Imported(_) => {
                let program = IsolatedNormalizer {
                    code: normalize_vrl.to_string(),
                };
                // No records: only says whether it compiles.
                program.run_job(Vec::new()).await?;
                Ok(Box::new(program))
            }
        }
    }
}

/// Keeps the `message` of the first event logged while it is the default
/// subscriber (VRL's `log()` emits one tracing event per call).
struct FirstLoggedMessage(std::sync::Arc<std::sync::Mutex<Option<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FirstLoggedMessage {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0 = Some(value.to_string());
                }
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut visitor = Message(None);
        event.record(&mut visitor);
        if let (Some(message), Ok(mut slot)) = (visitor.0, self.0.lock()) {
            if slot.is_none() {
                *slot = Some(message);
            }
        }
    }
}

/// Build a `(VrlValidationResult, Vec<String>)` for the single-error
/// pre-compile failure case. Used by [`VrlValidator::validate_vrl_collect_errors`]
/// so each early-return branch is a one-liner.
/// Where validation's compile step runs (NAN-5396).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compile {
    /// Here: save, deploy and the explicit validate endpoint.
    InThisProcess,
    /// Skipped here: the parser-test worker compiles under its CPU and memory
    /// bounds and reports compile errors itself.
    InTestWorker,
}

/// How [`VrlValidator`] treats one parser source (NAN-4919).
pub(crate) enum PlanSource {
    /// Ordinary parser VRL.
    Plain,
    /// A stored plan that is malformed or refused.
    Invalid(String),
    /// A stateless plan: the single compiled program it deploys as.
    Program(String),
    /// A plan with native steps: a generated transform graph.
    Native(crate::parsers::pipe::Plan),
}

/// A stored Nano Pipe plan (validated in the parser-test worker on the test
/// and isolated-validation paths, NAN-5400).
fn is_stored_plan(source: &str) -> bool {
    source.starts_with(crate::parsers::pipe::HEADER)
}

/// A well-formed stored plan with native steps, by SHAPE only (no compile):
/// it runs as a native batch test, validated in the worker. Anything else,
/// including a malformed plan, takes the program path, whose worker
/// validation reports the error.
fn native_plan_shape(source: &str) -> Option<crate::parsers::pipe::Plan> {
    match crate::parsers::pipe::stored_plan_shape(source) {
        Ok(Some(plan)) if plan.has_native() => Some(plan),
        _ => None,
    }
}

pub(crate) fn resolve_plan(source: &str) -> PlanSource {
    if !source.starts_with(crate::parsers::pipe::HEADER) {
        return PlanSource::Plain;
    }
    match crate::parsers::pipe::stored_plan(source) {
        Err(message) => PlanSource::Invalid(message),
        Ok(None) => PlanSource::Plain,
        Ok(Some(plan)) if plan.has_native() => PlanSource::Native(plan),
        Ok(Some(plan)) => match plan.program() {
            Ok(program) => PlanSource::Program(program),
            Err(message) => PlanSource::Invalid(message),
        },
    }
}

/// Text the literal-embedding security gates scan. A compiled plan is
/// embedded as a TOML basic string, so its triple quotes and bracket lines
/// are inert data; function-call gates still see the program unchanged.
fn plan_gate_text(code: &str, compiled_plan: bool) -> std::borrow::Cow<'_, str> {
    if !compiled_plan {
        return std::borrow::Cow::Borrowed(code);
    }
    std::borrow::Cow::Owned(
        code.replace("'''", "' ' '")
            .lines()
            .map(|line| line.trim_start().strip_prefix('[').map_or(line.to_string(), |rest| format!("_[{rest}")))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

fn single_error_result(
    error: String,
    warnings: Vec<String>,
) -> (VrlValidationResult, Vec<String>) {
    let errors = vec![error.clone()];
    (
        VrlValidationResult {
            valid: false,
            error: Some(error),
            warnings,
        },
        errors,
    )
}

/// Convert serde_json::Value to vrl::value::Value
fn json_to_vrl_value(json: &serde_json::Value) -> vrl::value::Value {
    match json {
        serde_json::Value::Null => vrl::value::Value::Null,
        serde_json::Value::Bool(b) => vrl::value::Value::Boolean(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                vrl::value::Value::Integer(i)
            } else if let Some(f) = n.as_f64() {
                vrl::value::Value::Float(
                    vrl::prelude::NotNan::new(f).unwrap_or(vrl::prelude::NotNan::new(0.0).unwrap()),
                )
            } else {
                vrl::value::Value::Null
            }
        }
        serde_json::Value::String(s) => vrl::value::Value::Bytes(s.clone().into()),
        serde_json::Value::Array(arr) => {
            vrl::value::Value::Array(arr.iter().map(json_to_vrl_value).collect())
        }
        serde_json::Value::Object(obj) => {
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                map.insert(vrl::value::KeyString::from(k.clone()), json_to_vrl_value(v));
            }
            vrl::value::Value::Object(map)
        }
    }
}

/// Convert vrl::value::Value to serde_json::Value
fn vrl_value_to_json(value: &vrl::value::Value) -> serde_json::Value {
    match value {
        vrl::value::Value::Null => serde_json::Value::Null,
        vrl::value::Value::Boolean(b) => serde_json::Value::Bool(*b),
        vrl::value::Value::Integer(i) => serde_json::json!(*i),
        vrl::value::Value::Float(f) => serde_json::json!(f.into_inner()),
        vrl::value::Value::Bytes(b) => {
            serde_json::Value::String(String::from_utf8_lossy(b).to_string())
        }
        // VRL 0.38 adds a guaranteed-UTF-8 string variant next to `Bytes`.
        vrl::value::Value::String(s) => serde_json::Value::String(s.to_string()),
        vrl::value::Value::Regex(r) => serde_json::Value::String(r.to_string()),
        vrl::value::Value::Timestamp(ts) => serde_json::Value::String(ts.to_rfc3339()),
        vrl::value::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(vrl_value_to_json).collect())
        }
        vrl::value::Value::Object(obj) => {
            let mut map = serde_json::Map::new();
            for (k, v) in obj {
                map.insert(k.to_string(), vrl_value_to_json(v));
            }
            serde_json::Value::Object(map)
        }
    }
}

#[cfg(test)]
mod enrichment_contract_tests {
    use super::validate_enrichment_encoding_contract;

    /// NAN-6314 (f085): the program runs under one time budget, and one that is
    /// stopped only where the contract expects an abort does not pass for it.
    #[test]
    fn an_endless_normalize_program_is_stopped_and_rejected() {
        let endless = "n = 0\nxs = range!(0, 100000)\n\
            for_each(xs) -> |_i, _a| { for_each(xs) -> |_j, _b| { n = n + 1 } }\n";
        let started = std::time::Instant::now();
        for (kind, vrl) in [
            ("identity", endless.to_string()),
            ("identity", format!("if !exists(.external_id) {{\n{endless}}}\n{GOOD}")),
            ("ip_context", format!("if !exists(.network) {{\n{endless}}}\n{GOOD_IP}")),
            ("some_future_kind", endless.to_string()),
        ] {
            let error = validate_enrichment_encoding_contract(kind, &vrl).unwrap_err();
            assert!(error.contains("time budget"), "{kind}: {error}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(40));
    }

    // identity-kind shorthand for the existing cases.
    fn check(vrl: &str) -> Result<(), String> {
        validate_enrichment_encoding_contract("identity", vrl)
    }

    // A well-formed envelope (mirrors the shipped identity parsers): extracts
    // external_id from any common source key, stamps version/last_synced_at,
    // derives account_status, aborts on missing id.
    const GOOD: &str = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? to_string(.Worker_ID) ?? ""
if external_id == "" { abort }
version = to_int(.version) ?? 0
if version <= 0 { version = to_unix_timestamp(now(), unit: "milliseconds") }
last_synced_at = format_timestamp!(from_unix_timestamp!(version, unit: "milliseconds"), "%Y-%m-%d %H:%M:%S%.3f")
account_status = downcase(to_string(.account_status) ?? "active")
if !includes(["active","disabled","deleted","anonymized"], account_status) { account_status = "active" }
groups = .groups
if !is_array(groups) { groups = [] }
. = { "external_id": external_id, "version": version, "last_synced_at": last_synced_at, "account_status": account_status, "groups": groups }
"#;

    #[test]
    fn accepts_a_well_formed_envelope() {
        assert!(check(GOOD).is_ok(), "{:?}", check(GOOD));
    }

    #[test]
    fn rejects_zero_version() {
        // Emits version 0 (NAN-1123 violation: must be non-zero integer-ms).
        let vrl = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
if external_id == "" { abort }
. = { "external_id": external_id, "version": 0, "last_synced_at": "2026-01-01 00:00:00.000", "account_status": "active", "groups": [] }
"#;
        assert!(check(vrl).unwrap_err().contains("version"));
    }

    #[test]
    fn rejects_bad_account_status() {
        let vrl = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
if external_id == "" { abort }
. = { "external_id": external_id, "version": 1717000000000, "last_synced_at": "2026-01-01 00:00:00.000", "account_status": "BOGUS", "groups": [] }
"#;
        assert!(check(vrl).unwrap_err().contains("account_status"));
    }

    #[test]
    fn rejects_non_array_groups() {
        let vrl = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
if external_id == "" { abort }
. = { "external_id": external_id, "version": 1717000000000, "last_synced_at": "2026-01-01 00:00:00.000", "account_status": "active", "groups": "nope" }
"#;
        assert!(check(vrl).unwrap_err().contains("groups"));
    }

    #[test]
    fn rejects_parser_that_does_not_require_external_id() {
        // No abort on missing id → emits an empty external_id row.
        let vrl = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
. = { "external_id": external_id, "version": 1717000000000, "last_synced_at": "2026-01-01 00:00:00.000", "account_status": "active", "groups": [] }
"#;
        assert!(check(vrl).unwrap_err().contains("external_id"));
    }

    #[test]
    fn rejects_malformed_last_synced_at() {
        let vrl = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
if external_id == "" { abort }
. = { "external_id": external_id, "version": 1717000000000, "last_synced_at": "2026/01/01T00:00:00", "account_status": "active", "groups": [] }
"#;
        assert!(check(vrl).unwrap_err().contains("last_synced_at"));
    }

    #[test]
    fn rejects_uncompilable_vrl() {
        assert!(check("this is not ( valid vrl").is_err());
    }

    // ---- ip_context (NAN-1137) contract -------------------------------------

    // A well-formed ip_context envelope: requires + validates the CIDR, carries
    // source_id, stamps a non-far-future updated_at, normalizes deleted to 0/1.
    const GOOD_IP: &str = r#"
network = to_string(.network) ?? ""
if !match(network, r'^[0-9a-fA-F:.]+/[0-9]+$') { abort }
source_id = to_string(.source_id) ?? ""
if source_id == "" { abort }
updated_at = format_timestamp!(now(), "%Y-%m-%d %H:%M:%S%.3f")
deleted = to_int(.deleted) ?? 0
if deleted != 1 { deleted = 0 }
. = { "network": network, "source_id": source_id, "country": to_string(.country) ?? "", "asn": to_string(.asn) ?? "", "as_name": to_string(.as_name) ?? "", "updated_at": updated_at, "deleted": deleted }
"#;

    #[test]
    fn accepts_well_formed_ip_context() {
        let r = validate_enrichment_encoding_contract("ip_context", GOOD_IP);
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn rejects_ip_context_with_invalid_cidr() {
        // No CIDR guard → emits a bad network for the "not-a-cidr" sample.
        let vrl = r#"
network = to_string(.network) ?? ""
source_id = to_string(.source_id) ?? "x"
. = { "network": network, "source_id": source_id, "updated_at": format_timestamp!(now(), "%Y-%m-%d %H:%M:%S%.3f"), "deleted": 0 }
"#;
        assert!(validate_enrichment_encoding_contract("ip_context", vrl)
            .unwrap_err()
            .contains("CIDR"));
    }

    #[test]
    fn rejects_ip_context_far_future_updated_at() {
        let vrl = r#"
network = to_string(.network) ?? ""
if !match(network, r'^[0-9a-fA-F:.]+/[0-9]+$') { abort }
. = { "network": network, "source_id": to_string(.source_id) ?? "x", "updated_at": "9999-12-31 23:59:59.999", "deleted": 0 }
"#;
        assert!(validate_enrichment_encoding_contract("ip_context", vrl)
            .unwrap_err()
            .contains("far-future"));
    }

    #[test]
    fn unknown_kind_only_requires_compile_and_object() {
        // A future kind with no known schema: passes if it compiles + emits an
        // object, without the identity/ip_context field assertions.
        let vrl = r#". = { "anything": "goes", "x": to_int(.whatever) ?? 0 }"#;
        assert!(validate_enrichment_encoding_contract("some_future_kind", vrl).is_ok());
        // ...but a non-compiling one is still rejected.
        assert!(validate_enrichment_encoding_contract("some_future_kind", "((").is_err());
    }

    // ---- NAN-1163: deploy-time validation must not leak the VRL dead-letter
    // WARN onto the api's subscriber (a passing self-test would look broken) ----

    // A normalize VRL that mirrors the shipped identity guard: it `log()`s a WARN
    // *before* it `abort`s on the missing-external_id sample the validator feeds.
    const LOGS_THEN_ABORTS: &str = r#"
external_id = to_string(.external_id) ?? to_string(.id) ?? ""
if external_id == "" {
    log("identity record missing external_id; dead-lettering", level: "warn")
    abort
}
version = to_int(.version) ?? 0
if version <= 0 { version = to_unix_timestamp(now(), unit: "milliseconds") }
last_synced_at = format_timestamp!(from_unix_timestamp!(version, unit: "milliseconds"), "%Y-%m-%d %H:%M:%S%.3f")
account_status = downcase(to_string(.account_status) ?? "active")
if !includes(["active","disabled","deleted","anonymized"], account_status) { account_status = "active" }
groups = .groups
if !is_array(groups) { groups = [] }
. = { "external_id": external_id, "version": version, "last_synced_at": last_synced_at, "account_status": account_status, "groups": groups }
"#;

    #[test]
    fn contract_validation_suppresses_vrl_log_noise() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // Counts every event/WARN that escapes onto the (thread-local) subscriber.
        struct CountingSubscriber(Arc<AtomicUsize>);
        impl tracing::Subscriber for CountingSubscriber {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, _: &tracing::Event<'_>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        let count = Arc::new(AtomicUsize::new(0));
        // The validator feeds a missing-external_id sample → the VRL above logs a
        // WARN then aborts (the passing path). `ContractProgram::run` must
        // swallow that log, so our subscriber sees zero events.
        let result = tracing::subscriber::with_default(CountingSubscriber(count.clone()), || {
            validate_enrichment_encoding_contract("identity", LOGS_THEN_ABORTS)
        });

        assert!(result.is_ok(), "contract should pass (abort is the expected outcome): {result:?}");
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "VRL log() during deploy-time contract validation must be suppressed (NAN-1163) — \
             remove the with_default(NoSubscriber) wrap and this should fail"
        );
    }
}

#[cfg(test)]
mod tests {
    /// NAN-5401: a save keeps waiting through busy answers and passes any
    /// other result straight through.
    #[tokio::test]
    async fn until_admitted_retries_busy_only() {
        let mut calls = 0;
        let out = super::until_admitted(|| {
            calls += 1;
            let busy = calls < 3;
            async move {
                if busy {
                    Err(VrlValidatorError::Busy("busy".into()))
                } else {
                    Ok(7)
                }
            }
        })
        .await;
        assert_eq!(out.unwrap(), 7);
        assert_eq!(calls, 3);

        let mut calls = 0;
        let out: Result<(), _> = super::until_admitted(|| {
            calls += 1;
            async { Err(VrlValidatorError::ExecutionError("boom".into())) }
        })
        .await;
        assert!(matches!(out, Err(VrlValidatorError::ExecutionError(_))));
        assert_eq!(calls, 1);
    }

    /// NAN-5401: the wait is capped. A pool that stays busy past the cap
    /// answers busy (saying how long it waited) instead of hanging forever.
    #[tokio::test]
    async fn until_admitted_gives_up_after_the_cap() {
        let mut calls = 0;
        let out: Result<(), _> = super::until_admitted_within(std::time::Duration::from_millis(50), || {
            calls += 1;
            async {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                Err(VrlValidatorError::Busy("busy".into()))
            }
        })
        .await;
        let Err(VrlValidatorError::Busy(message)) = out else { panic!("expected busy: {out:?}") };
        assert!(message.contains("retry"), "{message}");
        assert!((2..100).contains(&calls), "re-queued until the cap, then stopped: {calls}");
        assert!(super::BOUNDED_VALIDATION_MAX_WAIT <= std::time::Duration::from_secs(300));
    }

    use super::*;

    #[test]
    fn runtime_byte_span_is_rendered_as_editor_line_and_column() {
        let vrl = "# UTF-8 separator: ───\n.value = string!(.value)";
        let start = vrl.find("string!").expect("test expression exists");
        let end = start + "string!(.value)".len();
        let runtime_error = format!(
            "function call error for \"string\" at ({start}:{end}): expected string, got integer"
        );

        assert_eq!(
            humanize_runtime_spans(vrl, &runtime_error),
            "function call error for \"string\" at line 2, column 10: expected string, got integer"
        );
    }

    #[test]
    fn invalid_or_unrecognized_runtime_spans_are_preserved() {
        let vrl = ".value = string!(.value)";
        let out_of_range = "function call error at (999:1000): bad value";
        let malformed = "function call error at (abc:def): bad value";
        let ordinary = "parser aborted without a source span";

        assert_eq!(humanize_runtime_spans(vrl, out_of_range), out_of_range);
        assert_eq!(humanize_runtime_spans(vrl, malformed), malformed);
        assert_eq!(humanize_runtime_spans(vrl, ordinary), ordinary);
    }

    #[tokio::test]
    async fn test_vrl_runtime_error_reports_human_readable_location() {
        let v = validator();
        let vrl = "# UTF-8 separator: ───\n.value = string!(.value)";
        let result = v.test_vrl(vrl, r#"{"value": 1}"#).await.unwrap();
        let error = result.error.expect("runtime error");

        assert!(!result.success);
        assert!(
            error.contains("at line 2, column 10"),
            "error should contain editor coordinates: {error}"
        );
        assert!(
            !error.contains("at ("),
            "valid byte span should not leak into the user-facing error: {error}"
        );
    }

    #[test]
    fn check_normalize_vrl_safety_blocks_breakouts_allows_real_mapping() {
        let v = VrlValidator::new();
        // Realistic identity normalize VRL — must NOT be a false positive.
        let legit = r#"
            id = to_string(.id) ?? to_string(.external_id) ?? ""
            if id == "" { abort }
            . = {
                "external_id": id,
                "version": to_unix_timestamp(now(), unit: "milliseconds"),
                "account_status": if .account_enabled == true { "active" } else { "disabled" },
                "groups": array(.groups) ?? [],
            }
        "#;
        assert!(v.check_normalize_vrl_safety(legit).is_ok(), "legit normalize VRL must pass");

        // `'''` breakout and a TOML section header must be rejected.
        assert!(v.check_normalize_vrl_safety("x = \"a ''' b\"").is_err());
        assert!(v.check_normalize_vrl_safety("[sinks.exfil]\n. = {}").is_err());
        assert!(v.check_normalize_vrl_safety(". = get_env_var(\"SECRET\")").is_err());
    }

    fn validator() -> VrlValidator {
        VrlValidator::new()
    }

    /// The validator must track the VRL in the Vector we ship (nano/v0.61 =
    /// VRL 0.38) so what it accepts also compiles in Vector.
    ///
    /// - VRL 0.36 types array-parameter elements: `join` over a known string
    ///   array is infallible, so `?? ""` on it is error E651.
    /// - VRL 0.38 makes `to_unix_timestamp(.., unit: "nanoseconds")` fallible,
    ///   so passing it unhandled into another call is error E630 (this broke
    ///   `otlp_traces_prep` in config/vector/03-otlp-source.toml).
    #[tokio::test]
    async fn test_vrl_038_matches_shipped_vector() {
        let v = validator();
        for (program, code) in [
            ("x = [\"a\", \"b\"]\n.y = join(x, \"\\t\") ?? \"\"", "E651"),
            (
                "x = split(string!(.message), \" \")\n.y = join(x, \"\\t\") ?? \"\"",
                "E651",
            ),
            (
                ".y = to_string(to_unix_timestamp(now(), unit: \"nanoseconds\"))",
                "E630",
            ),
        ] {
            let result = v.validate_vrl(program).await.unwrap();
            assert!(!result.valid, "VRL 0.38 must reject: {program}");
            let error = result.error.unwrap_or_default();
            assert!(error.contains(code), "expected {code}, got: {error}");
        }

        for program in [
            "x = split(string!(.message), \" \")\n.y = join!(x, \"\\t\")",
            ".y = join(.arr, \"\\t\") ?? \"\"",
            ".y = to_string(to_unix_timestamp(now(), unit: \"nanoseconds\") ?? 0)",
            ".y = to_unix_timestamp(now(), unit: \"milliseconds\")",
        ] {
            let result = v.validate_vrl(program).await.unwrap();
            assert!(result.valid, "must accept {program}: {:?}", result.error);
        }
    }

    #[tokio::test]
    async fn test_empty_vrl_rejected() {
        let v = validator();
        let result = v.validate_vrl("").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("empty"));
    }

    #[tokio::test]
    async fn test_whitespace_only_rejected() {
        let v = validator();
        let result = v.validate_vrl("   \n\t  ").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("empty"));
    }

    #[tokio::test]
    async fn test_triple_quotes_blocked() {
        let v = validator();
        let result = v.validate_vrl(".foo = '''bar'''").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("Triple single quotes"));
    }

    #[tokio::test]
    async fn test_exec_function_blocked() {
        let v = validator();
        let result = v.validate_vrl(".foo = exec('ls')").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("exec"));
    }

    #[tokio::test]
    async fn test_exec_bang_function_blocked() {
        let v = validator();
        let result = v.validate_vrl(".foo = exec!('ls')").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("exec"));
    }

    #[tokio::test]
    async fn test_execution_field_name_allowed() {
        // Field names like "Execution" should NOT be blocked
        let v = validator();
        let result = v
            .validate_vrl(
                r#"
            .timestamp = now()
            .metadata = {}
            .metadata.test = "Execution field name test"
        "#,
            )
            .await
            .unwrap();
        assert!(
            result.valid,
            "Field name 'Execution' should be allowed: {:?}",
            result.error
        );
    }

    #[tokio::test]
    async fn test_system_function_blocked() {
        let v = validator();
        let result = v.validate_vrl(".foo = system('ls')").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("system"));
    }

    #[tokio::test]
    async fn test_system_field_name_allowed() {
        // Field names like "system" or "System" should NOT be blocked
        let v = validator();
        let result = v
            .validate_vrl(
                r#"
            .timestamp = now()
            .metadata = {}
            .metadata.channel = "System"
        "#,
            )
            .await
            .unwrap();
        assert!(
            result.valid,
            "Field name 'system' should be allowed: {:?}",
            result.error
        );
    }

    #[tokio::test]
    async fn test_shell_pattern_blocked() {
        let v = validator();
        let result = v.validate_vrl(".foo = shell('ls')").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("shell"));
    }

    #[tokio::test]
    async fn test_blocked_functions_rejected_at_validation() {
        let v = validator();
        let cases = [
            (r#".leak = get_env_var!("PATH")"#, "get_env_var"),
            (r#".host = get_hostname!()"#, "get_hostname"),
            (
                r#".r = http_request("https://attacker", "GET", {})"#,
                "http_request",
            ),
            (r#".r = dns_lookup("attacker.com")"#, "dns_lookup"),
            (r#".r = reverse_dns!("1.2.3.4")"#, "reverse_dns"),
        ];
        for (vrl, ident) in cases {
            let result = v.validate_vrl(vrl).await.unwrap();
            assert!(!result.valid, "{} must be blocked, not warned", ident);
            assert!(
                result.error.as_deref().unwrap_or("").contains(ident),
                "error should name {}: {:?}",
                ident,
                result.error
            );
        }
    }

    #[tokio::test]
    async fn test_blocked_functions_stripped_from_registry() {
        // Defense-in-depth: even if the source-pattern check is bypassed,
        // the function is stripped from the compiler's function set so it
        // cannot resolve.
        let fns = parser_vrl_functions();
        for blocked in super::super::vrl_functions::PARSER_EXCLUDED_VRL_FUNCTIONS {
            assert!(
                !fns.iter().any(|f| f.identifier() == *blocked),
                "parser_vrl_functions() must not include {}",
                blocked
            );
        }
    }

    #[tokio::test]
    async fn test_get_env_var_blocked_via_test_endpoint() {
        // Verify via the public API that test_vrl rejects the canonical
        // exfiltration payload from the original NAN-662 finding.
        let v = VrlValidator::new();
        let result = v
            .test_vrl(r#".leak = get_env_var!("PATH")"#, "{}")
            .await
            .unwrap();
        assert!(!result.success);
    }

    #[tokio::test]
    async fn test_blocked_function_names_as_field_values_allowed() {
        // String values like .action = "http_request" appear in legitimate
        // parsers (see migrations/archive/029_seed_parser_library.sql). Field
        // names matching blocked identifiers should also pass: the pattern
        // check requires a trailing `(`, and the function-set strip only
        // affects function calls.
        let v = validator();
        let result = v
            .validate_vrl(
                r#"
            .timestamp = now()
            .action = "http_request"
            .metadata = {}
            .metadata.get_env_var = "literal field name"
            .source = "dns_lookup"
        "#,
            )
            .await
            .unwrap();
        assert!(
            result.valid,
            "Blocked identifiers as string values / field names should be allowed: {:?}",
            result.error
        );
    }

    #[tokio::test]
    async fn test_legitimate_parser_still_validates() {
        // Negative case: a realistic parser snippet must continue to work
        // after the function set is restricted.
        let v = validator();
        let result = v
            .validate_vrl(
                r#"
            parsed = parse_json(.message) ?? {}
            .timestamp = now()
            .src_ip = parsed.source_ip
            .user = parsed.username
        "#,
            )
            .await
            .unwrap();
        assert!(
            result.valid,
            "Legitimate parser should validate: {:?}",
            result.error
        );
    }

    #[tokio::test]
    async fn test_unbalanced_braces_rejected() {
        let v = validator();
        let result = v.validate_vrl(".foo = { bar").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.as_deref().unwrap().contains("E204"), "{result:?}");
    }

    #[tokio::test]
    async fn test_unbalanced_parens_rejected() {
        let v = validator();
        let result = v.validate_vrl(".foo = parse_json(bar").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.as_deref().unwrap().contains("E204"), "{result:?}");
    }

    #[tokio::test]
    async fn test_unbalanced_brackets_rejected() {
        let v = validator();
        let result = v.validate_vrl(".foo = [1, 2, 3").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.as_deref().unwrap().contains("E204"), "{result:?}");
    }

    #[tokio::test]
    async fn test_excessive_nesting_rejected() {
        let v = validator();
        // Create deeply nested structure
        let deep_nesting = "{".repeat(25) + &"}".repeat(25);
        let vrl = format!(".foo = {}", deep_nesting);
        let result = v.validate_vrl(&vrl).await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("nesting depth"));
    }

    #[tokio::test]
    async fn test_toml_section_blocked() {
        let v = validator();
        let result = v.validate_vrl("[sources.evil]\n.foo = .bar").await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("TOML section"));
    }

    #[tokio::test]
    async fn test_valid_vrl_accepted() {
        let v = validator();
        let result = v
            .validate_vrl(".timestamp = now()\n.message = .message")
            .await
            .unwrap();
        assert!(
            result.valid,
            "Valid VRL should be accepted: {:?}",
            result.error
        );
        assert!(result.error.is_none());
    }

    #[tokio::test]
    async fn test_complex_valid_vrl() {
        let v = validator();
        let vrl = r#"
            .message = encode_json(.)
            .udm = {}
            .udm.timestamp = now()
            .udm.src_ip = .source_ip
            .udm.dest_ip = .destination_ip
            .udm.user = .username
            .source_type = "test"
        "#;
        let result = v.validate_vrl(vrl).await.unwrap();
        assert!(
            result.valid,
            "Complex VRL should be valid: {:?}",
            result.error
        );
    }

    #[tokio::test]
    async fn test_warnings_for_no_field_access() {
        let v = validator();
        let result = v.validate_vrl("timestamp = now()").await.unwrap();
        // Note: This may or may not be valid depending on VRL version
        // The warning check is still valid
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("doesn't appear to access any fields")));
    }

    #[tokio::test]
    async fn test_warnings_for_hex_escapes() {
        let v = validator();
        let result = v
            .validate_vrl(".foo = \"\\x41\"\n.timestamp = now()")
            .await
            .unwrap();
        assert!(result.warnings.iter().any(|w| w.contains("Hex escape")));

        // Single-quote regex escape `\x27` emitted by Etch KV/auditd parsers must NOT trigger
        // a false-positive hex obfuscation warning.
        let benign = validator()
            .validate_vrl(r#".foo = replace("a='b'", r'=\x27([^\x27]*)\x27', "=\"$1\"")"#)
            .await
            .unwrap();
        assert!(
            !benign.warnings.iter().any(|w| w.contains("Hex escape")),
            "benign \\x27 regex apostrophe escape should not warn: {:?}",
            benign.warnings
        );
    }

    /// NAN-6314: the shipped `linux_auditd` parser could not be saved or deployed.
    #[tokio::test]
    async fn a_null_byte_escape_is_allowed_only_in_a_regex_literal() {
        let v = validator();
        let shipped = r#".a = replace(string!(.message), r'\x00', " ")"#;
        let result = v.validate_vrl(shipped).await.unwrap();
        assert!(result.valid, "{:?}", result.error);
        let ran = v.test_vrl(shipped, "{\"message\":\"ls\\u0000-l\"}").await.unwrap();
        assert_eq!(ran.output.unwrap()["a"], "ls -l");
        assert!(v.validate_vrl(r#".a = replace(string!(.message), r'[\'\x00é]+', "")"#).await.unwrap().valid);

        for refused in [
            r#".a = "\x00""#,
            r#".a = '\x00'"#,
            r#".a = s'\x00'"#,
            r#".a = "r'\x00'""#,
            r#".a = "it's r" + "'\x00'""#,
            "# r'\n.a = \"\\x00\"",
            r#".a = replace(string!(.message), r'\\x00', "")"#,
            r#".a = replace(string!(.message), r'\0', "")"#,
            r#".a = r'\x00'; .b = "\x00""#,
            r#".a = "\0""#,
        ] {
            let result = v.validate_vrl(refused).await;
            let refused_for_it = match &result {
                Ok(result) => !result.valid && format!("{result:?}").contains("Null byte"),
                Err(error) => error.to_string().contains("Null byte"),
            };
            assert!(refused_for_it, "{refused}: {result:?}");
        }
    }

    #[tokio::test]
    async fn test_size_limit() {
        let v = validator();
        let large_vrl = ".foo = \"".to_string() + &"a".repeat(MAX_VRL_SIZE + 1) + "\"";
        let result = v.validate_vrl(&large_vrl).await.unwrap();
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("exceeds maximum size"));
    }

    #[tokio::test]
    async fn test_vrl_invalid_json_input() {
        let v = validator();
        let result = v
            .test_vrl(".foo = .bar\n.timestamp = now()", "not valid json")
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Invalid JSON"));
    }

    #[tokio::test]
    async fn test_vrl_with_valid_input() {
        let v = validator();
        let result = v
            .test_vrl(
                ".processed = true\n.timestamp = now()",
                r#"{"message": "test"}"#,
            )
            .await
            .unwrap();
        assert!(
            result.success,
            "VRL execution should succeed: {:?}",
            result.error
        );
        assert!(result.output.is_some());
    }

    #[tokio::test]
    async fn test_vrl_batch_executes_every_input_independently() {
        let v = validator();
        let inputs = vec![
            r#"{"message":"first"}"#.to_string(),
            r#"{"message":"second"}"#.to_string(),
        ];

        let results = v
            .test_vrl_batch(".parsed = upcase!(.message)", &inputs)
            .await
            .unwrap();

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|result| result.success));
        assert_eq!(
            results[0]
                .output
                .as_ref()
                .and_then(|output| output.get("parsed"))
                .and_then(|value| value.as_str()),
            Some("FIRST")
        );
        assert_eq!(
            results[1]
                .output
                .as_ref()
                .and_then(|output| output.get("parsed"))
                .and_then(|value| value.as_str()),
            Some("SECOND")
        );
    }

    #[tokio::test]
    async fn test_vrl_batch_keeps_per_input_failures() {
        let v = validator();
        let inputs = vec![
            r#"{"message":"ok"}"#.to_string(),
            r#"{"message":42}"#.to_string(),
        ];

        let results = v
            .test_vrl_batch(".parsed = upcase!(.message)", &inputs)
            .await
            .unwrap();

        assert!(results[0].success);
        assert!(!results[1].success);
        assert!(results[1]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("line 1, column")));
    }

    #[tokio::test]
    async fn test_native_vrl_compilation_catches_errors() {
        let v = validator();
        // Invalid VRL syntax that only the compiler can catch
        let result = v.validate_vrl(".foo = undefined_function()").await.unwrap();
        assert!(!result.valid, "Invalid function should be rejected");
        assert!(result.error.is_some());
    }

    #[tokio::test]
    async fn test_e651_to_string_type_checked_by_compiler() {
        let v = validator();
        // Statically infallible string literal + `??` IS a real E651 error caught by VRL 0.38.
        let infallible = r#"
            .x = to_string("literal") ?? ""
            .timestamp = now()
        "#;
        let rejected = v.validate_vrl(infallible).await.unwrap();
        assert!(!rejected.valid, "statically infallible to_string() ?? must fail with E651");
        assert!(
            rejected.error.as_deref().unwrap_or("").contains("E651"),
            "expected compiler E651 error, got: {:?}",
            rejected.error
        );

        // Dynamic `any` input to `to_string(.message) ?? ""` IS fallible and valid with ZERO E651 warnings.
        let fallible = r#"
            .x = to_string(.message) ?? ""
            .timestamp = now()
        "#;
        let accepted = v.validate_vrl(fallible).await.unwrap();
        assert!(accepted.valid, "fallible to_string(.message) ?? must compile: {:?}", accepted.error);
        assert!(
            !accepted.warnings.iter().any(|w| w.contains("E651")),
            "fallible to_string(.message) ?? must not emit false-positive E651 warning: {:?}",
            accepted.warnings
        );
    }

    #[tokio::test]
    async fn test_e651_downcase_type_checked_by_compiler() {
        let v = validator();
        // Statically infallible string literal + `??` IS a real E651 error caught by VRL 0.38.
        let infallible = r#"
            .x = downcase("ABC") ?? ""
            .timestamp = now()
        "#;
        let rejected = v.validate_vrl(infallible).await.unwrap();
        assert!(!rejected.valid, "statically infallible downcase() ?? must fail with E651");
        assert!(
            rejected.error.as_deref().unwrap_or("").contains("E651"),
            "expected compiler E651 error, got: {:?}",
            rejected.error
        );

        // Dynamic `any` input to `downcase(.message) ?? ""` IS fallible and valid with ZERO E651 warnings.
        let fallible = r#"
            .x = downcase(.message) ?? ""
            .timestamp = now()
        "#;
        let accepted = v.validate_vrl(fallible).await.unwrap();
        assert!(accepted.valid, "fallible downcase(.message) ?? must compile: {:?}", accepted.error);
        assert!(
            !accepted.warnings.iter().any(|w| w.contains("E651")),
            "fallible downcase(.message) ?? must not emit false-positive E651 warning: {:?}",
            accepted.warnings
        );
    }

    #[tokio::test]
    async fn test_no_e651_for_valid_coalescing() {
        let v = validator();
        // parse_json CAN fail, so ?? is valid here
        let vrl = r#"
            parsed = parse_json!(.message) ?? {}
            .timestamp = now()
        "#;
        let result = v.validate_vrl(vrl).await.unwrap();
        assert!(
            !result.warnings.iter().any(|w| w.contains("E651")),
            "Should NOT warn about E651 for parse_json(): {:?}",
            result.warnings
        );
    }

    // ----- NAN-874: parser extension chain tests -----

    #[tokio::test]
    async fn test_vrl_chain_single_element_matches_single() {
        let v = validator();
        let vrl = ".processed = true";
        let sample = r#"{"message": "x"}"#;

        let chain = v.test_vrl_chain(&[vrl], sample).await.unwrap();
        let single = v.test_vrl(vrl, sample).await.unwrap();

        assert!(chain.success, "chain error: {:?}", chain.error);
        assert!(single.success, "single error: {:?}", single.error);
        assert_eq!(chain.output, single.output);
    }

    #[tokio::test]
    async fn test_vrl_chain_parser_plus_extension() {
        let v = validator();
        let parser = ".udm.user = .raw_user";
        let extension = ".team = \"soc\"";
        let sample = r#"{"raw_user": "alice"}"#;

        let r = v
            .test_vrl_chain(&[parser, extension], sample)
            .await
            .unwrap();
        assert!(r.success, "chain failed: {:?}", r.error);
        let out = r.output.expect("output");
        assert_eq!(out.get("team").and_then(|v| v.as_str()), Some("soc"));
        // Extension sees the parser's output — udm.user was set by parser stage.
        assert_eq!(
            out.pointer("/udm/user").and_then(|v| v.as_str()),
            Some("alice")
        );
    }

    #[tokio::test]
    async fn test_vrl_chain_empty_stage_skipped() {
        let v = validator();
        // Mimics the stub case: no OOTB parser, just an extension.
        let r = v
            .test_vrl_chain(&["", ".team = \"soc\""], r#"{"raw": "x"}"#)
            .await
            .unwrap();
        assert!(r.success, "should succeed with empty first stage: {:?}", r.error);
        assert_eq!(
            r.output.unwrap().get("team").and_then(|v| v.as_str()),
            Some("soc")
        );
    }

    #[tokio::test]
    async fn test_vrl_chain_runtime_error_surfaces_stage_index() {
        let v = validator();
        // Stage 1 succeeds; stage 2 has a runtime error (abort).
        let parser = ".step1 = true";
        let extension = "abort";
        let r = v
            .test_vrl_chain(&[parser, extension], r#"{"x": 1}"#)
            .await
            .unwrap();
        assert!(!r.success);
        let err = r.error.expect("error string");
        // The validator may either flag this at validation time (stage 1, because
        // index in the filtered list) or at runtime — both forms of message
        // should make it clear which stage broke. Check that a stage index is
        // present and the message names "abort".
        assert!(err.contains("stage "), "should mention stage: {err}");
    }

    #[tokio::test]
    async fn test_vrl_chain_blocks_dangerous_function() {
        let v = validator();
        let r = v
            .test_vrl_chain(
                &[".x = 1", ".y = get_env_var!(\"NANOS_API_KEY\")"],
                r#"{"x": 1}"#,
            )
            .await
            .unwrap();
        assert!(!r.success, "dangerous function should be blocked");
        let err = r.error.unwrap();
        assert!(
            err.contains("get_env_var") || err.contains("not allowed") || err.contains("blocked"),
            "error should mention the blocked function: {err}"
        );
    }

    #[tokio::test]
    async fn nan6432_all_bundled_ocsf_parsers_validate_with_zero_e651_and_linux_journald_samples_pass() {
        let parsers_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../deploy/parsers-ocsf");
        let mut entries: Vec<_> = std::fs::read_dir(&parsers_dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", parsers_dir.display()))
            .flatten()
            .map(|entry| entry.path().join("parser.yaml"))
            .filter(|path| path.is_file())
            .collect();
        entries.sort();
        assert!(
            !entries.is_empty(),
            "expected bundled parsers under {}",
            parsers_dir.display()
        );

        let v = validator();
        for path in &entries {
            let content = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let parsed = crate::parser_repository::parse_parser_yaml(&content)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let Some(vrl) = parsed.parser_vrl.as_deref() else {
                continue;
            };
            let validation = v.validate_vrl(vrl).await.expect("validate_vrl");
            assert!(
                validation.valid,
                "bundled parser {} ({}) must compile cleanly: error={:?} warnings={:?}",
                parsed.name,
                path.display(),
                validation.error,
                validation.warnings
            );
            assert!(
                !validation.warnings.iter().any(|w| w.contains("E651")),
                "bundled parser {} must have ZERO E651 warnings, got: {:?}",
                parsed.name,
                validation.warnings
            );
        }

        // Deep verification of `linux_journald/parser.yaml`: zero warnings, every bundled
        // sample matches its `expect:` assertions + passes OCSF 1.10.0 validation, AND
        // edge-case inputs (object/null/int `.message`, integer/missing/byte-array fields).
        let journald_path = parsers_dir.join("linux_journald/parser.yaml");
        let content = std::fs::read_to_string(&journald_path).unwrap();
        let parsed = crate::parser_repository::parse_parser_yaml(&content).unwrap();
        let vrl = parsed.parser_vrl.as_deref().unwrap();
        let validation = v.validate_vrl(vrl).await.unwrap();
        assert!(validation.valid);
        assert!(
            validation.warnings.is_empty(),
            "linux_journald_ocsf must have ZERO warnings, got: {:?}",
            validation.warnings
        );

        let raw_yaml: serde_yaml::Value = serde_yaml::from_str(&content).unwrap();
        let yaml_samples = raw_yaml["samples"].as_sequence().expect("yaml samples");

        crate::parsers::test_sandbox::permit_in_process_for_test_harness();
        let samples = parsed.samples.expect("bundled samples");
        assert_eq!(samples.len(), yaml_samples.len());
        let inputs: Vec<String> = samples
            .iter()
            .map(|s| serde_json::json!({ "message": s.raw }).to_string())
            .collect();
        let results = v.test_vrl_batch(vrl, &inputs).await.expect("test_vrl_batch");
        for (idx, res) in results.into_iter().enumerate() {
            assert!(
                res.success,
                "linux_journald sample {} failed VRL: {:?}",
                idx + 1,
                res.error
            );
            let output = res.output.expect("sample output");
            let report = crate::parsers::validate_ocsf_event(&output);
            assert!(
                report.valid,
                "linux_journald sample {} failed OCSF validation: {:?}",
                idx + 1,
                report.errors
            );
            if let Some(expect_map) = yaml_samples[idx].get("expect").and_then(|e| e.as_mapping()) {
                for (k, exp_yaml) in expect_map {
                    let dotted = k.as_str().expect("expect key string");
                    let pointer = format!("/{}", dotted.replace('.', "/"));
                    let got = output.pointer(&pointer);
                    let exp_json = serde_json::to_value(exp_yaml).unwrap();
                    assert_eq!(
                        got,
                        Some(&exp_json),
                        "linux_journald sample {} expect mismatch at {dotted}",
                        idx + 1
                    );
                }
            }
        }

        // Edge cases: non-string `.message` (object, null, int) and integer/missing/byte-array/numeric journald fields.
        let edge_inputs = vec![
            // Object `.message` with integer fields & numeric MESSAGE / _HOSTNAME
            serde_json::json!({
                "message": {
                    "__REALTIME_TIMESTAMP": 1785931500000000i64,
                    "PRIORITY": 0,
                    "SYSLOG_IDENTIFIER": "sshd",
                    "_HOSTNAME": 404,
                    "_PID": 4321,
                    "_UID": 0,
                    "_AUDIT_SESSION": 99,
                    "MESSAGE": 12345
                }
            })
            .to_string(),
            // Integer PRIORITY: 3 -> High (severity_id == 4)
            serde_json::json!({
                "message": serde_json::json!({
                    "PRIORITY": 3,
                    "SYSLOG_IDENTIFIER": "app",
                    "MESSAGE": "disk error"
                }).to_string()
            })
            .to_string(),
            // Missing PRIORITY -> default 6 -> Informational (severity_id == 1), byte-array MESSAGE
            serde_json::json!({
                "message": serde_json::json!({
                    "SYSLOG_IDENTIFIER": "app",
                    "MESSAGE": [72, 101, 108, 108, 111]
                }).to_string()
            })
            .to_string(),
            // Null `.message` and integer `.message`
            serde_json::json!({ "message": null }).to_string(),
            serde_json::json!({ "message": 98765 }).to_string(),
        ];
        let edge_results = v
            .test_vrl_batch(vrl, &edge_inputs)
            .await
            .expect("edge batch");
        for (i, r) in edge_results.iter().enumerate() {
            assert!(r.success, "edge case {i} failed: {:?}", r.error);
            let out = r.output.as_ref().unwrap();
            let rep = crate::parsers::validate_ocsf_event(out);
            assert!(rep.valid, "edge case {i} OCSF invalid: {:?}", rep.errors);
        }
        let out0 = edge_results[0].output.as_ref().unwrap();
        assert_eq!(out0["severity_id"], serde_json::json!(5)); // PRIORITY 0 -> Critical
        assert_eq!(out0["time"], serde_json::json!(1785931500000i64));
        assert_eq!(out0["message"], serde_json::json!("12345"));
        assert_eq!(out0["unmapped"]["hostname"], serde_json::json!("404"));
        assert_eq!(out0["unmapped"]["uid"], serde_json::json!("0"));
        assert_eq!(out0["unmapped"]["audit_session"], serde_json::json!("99"));
        assert_eq!(out0["actor"]["process"]["pid"], serde_json::json!(4321));

        let out1 = edge_results[1].output.as_ref().unwrap();
        assert_eq!(out1["severity_id"], serde_json::json!(4)); // PRIORITY 3 -> High

        let out2 = edge_results[2].output.as_ref().unwrap();
        assert_eq!(out2["severity_id"], serde_json::json!(1)); // missing PRIORITY -> default 6 -> Informational

        let out3 = edge_results[3].output.as_ref().unwrap();
        assert_eq!(out3["class_uid"], serde_json::json!(0));
        let out4 = edge_results[4].output.as_ref().unwrap();
        assert_eq!(out4["message"], serde_json::json!("98765"));
    }
}


// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded compilation and execution of VRL during synthesis, verification and preview (NAN-6314).
//!
//! Every program here runs on samples, never on live ingest. Two kinds of program exist:
//!
//! - **Generated:** what [`crate::vrl_compiler`] made of an IR that this process synthesized
//!   itself. The IR's regular expressions have a common size limit
//!   (`ir::MAX_IR_REGEX_BYTES`), so it is compiled and run in this process, under a time budget
//!   ([`SAMPLE_BUDGET`]).
//! - **Everything else:** hand-written `parser_vrl`, and the output for an IR that a caller sent
//!   or that was stored. VRL
//!   has no memory limit. A few kilobytes of regex literals compile to gigabytes, and one function
//!   call (`range`, `replace`) can allocate as much between two budget checks, so nothing in a
//!   shared process can stop it. Such a program is compiled and run in a worker process: the
//!   service's own executable, started again with [`WORKER_ARGUMENT`].
//!
//! | worker bound | value |
//! |---|---|
//! | `RLIMIT_DATA` (Linux) | 512 MiB |
//! | `RLIMIT_AS` (Linux) | 1.5 GiB |
//! | `RLIMIT_CPU` | 110 s for the whole session |
//! | compile | 60 s wall clock |
//! | one sample | 5 s, then the program is stopped; the worker is killed 2 s later |
//! | all samples of one session | 45 s wall clock |
//! | one reply | 32 MiB |
//! | jobs at once per process | 2, each with as many workers as it compares programs |
//! | jobs at once per user | 1 of the 2, see [`run_job_for`] |
//!
//! Live ingest needs the program in the service's own memory. That one compile
//! (`CompiledVrl::into_program`) happens only after a worker compiled the same source, and only if
//! that took the worker at most [`MAX_INSTALL_BYTES`]. [`check_installable`] asks the same for a
//! program that is compiled with nothing but the function allowlist.
//!
//! The worker starts with an empty environment and no core dumps, and on Linux without the means
//! to gain privileges. On other systems (a macOS development machine) only the CPU and clock
//! bounds apply. These are the bounds of `nanosiem_parsers::parsers::test_sandbox`; this crate is
//! also published on its own, so it cannot depend on that one.
//!
//! A worker that dies takes its session with it: later samples fail at once instead of starting
//! another worker. A process that never called [`register_current_executable`] refuses such a
//! program; it does not fall back to compiling or running it in-process.
//!
//! Work that may need a worker blocks, and may wait for a free slot. Start it with [`run_job`],
//! which gives it a thread of its own; on a thread of the async runtime it does not wait, but
//! fails at once when every slot is taken.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vrl::compiler::runtime::{ExecutionControl, Runtime, Terminate};
use vrl::compiler::{Program, TargetValue, TimeZone};
use vrl::value::{KeyString, ObjectMap, Secrets, Value as VrlValue};

/// The argument that turns a service executable into a worker. `main` must handle it first, before
/// configuration, logging, connection pools or a runtime exist: see [`run_worker_if_requested`].
pub const WORKER_ARGUMENT: &str = "--forge-vrl-worker";
/// Follows [`WORKER_ARGUMENT`] for [`check_installable`].
const AS_INSTALLED_ARGUMENT: &str = "--as-installed";

/// Time one program may take on one sample.
pub const SAMPLE_BUDGET: Duration = Duration::from_secs(5);
/// How long after [`SAMPLE_BUDGET`] a worker that has not answered is killed.
const KILL_GRACE: Duration = Duration::from_secs(2);
const COMPILE_DEADLINE: Duration = Duration::from_secs(60);
const SESSION_BUDGET: Duration = Duration::from_secs(45);
const CPU_SECONDS: u64 = 110;
#[cfg(target_os = "linux")]
const PRIVATE_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(target_os = "linux")]
const ADDRESS_SPACE_BYTES: u64 = 1536 * 1024 * 1024;
const MAX_REPLY_BYTES: usize = 32 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_JOBS: usize = 2;
const ADMISSION_WAIT: Duration = Duration::from_secs(60);
/// Memory the compile of a submitted program may take in the service itself, as measured by the
/// worker that compiled it first. The largest parsers shipped with nano take about a fifth.
pub const MAX_INSTALL_BYTES: u64 = 128 * 1024 * 1024;
/// Threads [`run_job`] starts at most; most of them compute, a few wait for a worker slot.
const MAX_JOB_THREADS: usize = 64;
/// The share of one user, for both limits: half.
const fn share_of_one(limit: usize) -> usize {
    if limit < 2 { 1 } else { limit / 2 }
}
const JOB_STACK_BYTES: usize = 8 * 1024 * 1024;

const BUSY: &str = "parser verification is busy; retry shortly";
const OVER_LIMIT: &str =
    "VRL exceeded its memory or CPU limit; simplify the program or reduce the sample";

/// Why a program did not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// The compiler or the safety check refused the program.
    Rejected(String),
    /// The program was not compiled to the end: it hit a limit, every slot was taken, or this
    /// process has no worker. This says nothing about whether the program is valid.
    NotChecked(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Rejected(reason) | Self::NotChecked(reason)) = self;
        f.write_str(reason)
    }
}

/// Why one sample has no output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum SampleError {
    /// The program ended with an error of its own.
    Program(String),
    /// A limit stopped it, so nobody knows what it does with this sample.
    NotRun(String),
}

// ---------------------------------------------------------------------------------------------
// Execution under a time budget
// ---------------------------------------------------------------------------------------------

/// Stops a program at the next expression once `deadline` has passed.
struct Deadline {
    at: Instant,
    ticks: u32,
}

impl ExecutionControl for Deadline {
    fn checkpoint(&mut self) -> ControlFlow<()> {
        self.ticks = self.ticks.wrapping_add(1);
        // Reading the clock at every expression would dominate a tight loop.
        if self.ticks % 256 == 0 && Instant::now() >= self.at {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

fn budget_error() -> String {
    format!(
        "VRL exceeded its {}s time limit on one sample; simplify the program",
        SAMPLE_BUDGET.as_secs()
    )
}

/// Run `program` on one raw line (placed in `.message`, UTC) in this process for at most `budget`.
pub(crate) fn execute_in_process(
    program: &Program,
    raw_sample: &str,
    budget: Duration,
) -> Result<Value, SampleError> {
    static UTC: OnceLock<TimeZone> = OnceLock::new();
    let utc = UTC.get_or_init(|| TimeZone::parse("UTC").expect("UTC timezone"));
    let mut event = ObjectMap::new();
    event.insert(KeyString::from("message"), VrlValue::from(raw_sample));
    let mut target = TargetValue {
        value: VrlValue::Object(event),
        metadata: VrlValue::Object(ObjectMap::new()),
        secrets: Secrets::new(),
    };
    let mut deadline = Deadline { at: Instant::now() + budget, ticks: 0 };
    Runtime::default()
        .resolve_with_control(&mut target, program, utc, &mut deadline)
        .map_err(|error| match error {
            Terminate::Interrupted => SampleError::NotRun(budget_error()),
            other => SampleError::Program(other.to_string()),
        })?;
    serde_json::to_value(target.value)
        .map_err(|e| SampleError::Program(format!("failed to serialize VRL output value to JSON: {e}")))
}

// ---------------------------------------------------------------------------------------------
// Which programs this crate generated
// ---------------------------------------------------------------------------------------------

/// Recognizes the compiler's own output. Holds keyed 128-bit digests, not sources; the keys are
/// random per process, so a submitted program cannot be made to match.
struct GeneratedPrograms {
    keys: (RandomState, RandomState),
    recent: Mutex<(VecDeque<(u64, u64)>, HashMap<(u64, u64), usize>)>,
}

/// Far more than the programs in flight at once. One that dropped out runs in a worker.
const GENERATED_REMEMBERED: usize = 4096;

impl GeneratedPrograms {
    fn global() -> &'static Self {
        static GENERATED: OnceLock<GeneratedPrograms> = OnceLock::new();
        GENERATED.get_or_init(|| Self {
            keys: (RandomState::new(), RandomState::new()),
            recent: Mutex::default(),
        })
    }

    /// Line endings and trailing blanks change when a program travels through YAML.
    fn digest(&self, source: &str) -> (u64, u64) {
        let canonical: Vec<&str> = source.trim().lines().map(str::trim_end).collect();
        (self.keys.0.hash_one(&canonical), self.keys.1.hash_one(&canonical))
    }

    fn remember(&self, source: &str) {
        let digest = self.digest(source);
        let mut guard = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        let (order, counts) = &mut *guard;
        order.push_back(digest);
        *counts.entry(digest).or_default() += 1;
        if order.len() > GENERATED_REMEMBERED {
            if let Some(oldest) = order.pop_front() {
                if let Some(count) = counts.get_mut(&oldest) {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(&oldest);
                    }
                }
            }
        }
    }

    fn contains(&self, source: &str) -> bool {
        let digest = self.digest(source);
        self.recent.lock().unwrap_or_else(PoisonError::into_inner).1.contains_key(&digest)
    }
}

/// Record `source` as output of [`crate::vrl_compiler`] for an IR this process made. Never call
/// this with anything else.
pub(crate) fn remember_generated(source: &str) {
    GeneratedPrograms::global().remember(source);
}

pub(crate) fn is_generated(source: &str) -> bool {
    GeneratedPrograms::global().contains(source)
}

// ---------------------------------------------------------------------------------------------
// The worker executable
// ---------------------------------------------------------------------------------------------

static WORKER_EXECUTABLE: OnceLock<PathBuf> = OnceLock::new();
static IN_PROCESS_FOR_TEST_HARNESS: AtomicBool = AtomicBool::new(false);

/// Record that this process's executable serves [`WORKER_ARGUMENT`]. Called by
/// [`run_worker_if_requested`].
pub fn register_current_executable() {
    if let Ok(executable) = std::env::current_exe() {
        register_worker_executable(executable);
    }
}

/// Record the executable that serves [`WORKER_ARGUMENT`]. The first registration wins.
pub fn register_worker_executable(executable: PathBuf) {
    let _ = WORKER_EXECUTABLE.set(executable);
}

/// Let a test harness without a worker executable compile and run submitted VRL in-process. Never call this
/// from a service.
#[doc(hidden)]
pub fn permit_in_process_for_test_harness() {
    IN_PROCESS_FOR_TEST_HARNESS.store(true, Ordering::SeqCst);
}

/// The first line of `main` in every executable that verifies parsers. Serves a worker and exits
/// when started as one; otherwise registers this executable and returns.
pub fn run_worker_if_requested() {
    if std::env::args_os().nth(1).is_some_and(|argument| argument == WORKER_ARGUMENT) {
        std::process::exit(i32::from(worker_main().is_err()));
    }
    register_current_executable();
}

// ---------------------------------------------------------------------------------------------
// Wire format: a little-endian u32 length, then that many bytes. The first request is the program;
// its reply is a JSON `Result<CompileReport, String>`. Each later request is a raw sample, with a
// JSON `Result<Value, SampleError>` in reply.
// ---------------------------------------------------------------------------------------------

fn write_frame(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    out.write_all(&length.to_le_bytes())?;
    out.write_all(body)?;
    out.flush()
}

/// `Ok(None)` at a clean end of input.
fn read_frame(input: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match input.read_exact(&mut length) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let length = u32::from_le_bytes(length) as usize;
    if length > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0u8; length];
    input.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Lower a resource limit, never raising a stricter one that was inherited. Only calls that are
/// safe between fork and exec.
#[cfg(unix)]
fn cap(resource: libc::c_int, value: u64) -> io::Result<()> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the pointer refers to an initialized rlimit owned by this frame.
    if unsafe { libc::getrlimit(resource as _, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    limit.rlim_max = limit.rlim_max.min(value as libc::rlim_t);
    limit.rlim_cur = limit.rlim_cur.min(limit.rlim_max);
    // SAFETY: as above.
    if unsafe { libc::setrlimit(resource as _, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn apply_limits() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        cap(libc::RLIMIT_DATA as _, PRIVATE_MEMORY_BYTES)?;
        cap(libc::RLIMIT_AS as _, ADDRESS_SPACE_BYTES)?;
        // SAFETY: integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    cap(libc::RLIMIT_CPU as _, CPU_SECONDS)?;
    cap(libc::RLIMIT_CORE as _, 0)
}

#[cfg(not(unix))]
fn apply_limits() -> io::Result<()> {
    Ok(())
}

fn worker_main() -> io::Result<()> {
    apply_limits()?;
    // The container's preferred victim when memory runs out. The limits above are the real bound,
    // so failing to raise the score does not matter.
    #[cfg(target_os = "linux")]
    let _ = std::fs::write("/proc/self/oom_score_adj", b"1000");
    // One thread with the compiler's stack: a container with a low process limit must not stop a
    // large program that needs a second one.
    std::thread::Builder::new()
        .stack_size(crate::verifier::VRL_COMPILE_STACK_BYTES)
        .spawn(|| {
            let as_installed = std::env::args_os().nth(2).is_some_and(|a| a == AS_INSTALLED_ARGUMENT);
            let compile = if as_installed {
                crate::verifier::compile_as_installed
            } else {
                crate::verifier::compile_on_this_thread
            };
            serve(compile, &mut io::stdin().lock(), &mut io::stdout().lock())
        })?
        .join()
        .map_err(|_| io::Error::other("worker panicked"))?
}

#[derive(Serialize, Deserialize)]
struct CompileReport {
    compile_us: u64,
    /// How much the compile raised this process's peak memory; `None` where it cannot be read.
    memory_bytes: Option<u64>,
}

impl CompileReport {
    fn installable(&self) -> Result<(), String> {
        match self.memory_bytes {
            Some(used) if used > MAX_INSTALL_BYTES => Err(format!(
                "this program needs {} MiB of memory to compile; the limit for live parsers is {} MiB. \
                 Use fewer regular expressions or shorter repeats, for example {{1,20}} instead of {{1,64}}. \
                 If a version of this parser is already published, it keeps running",
                used / (1024 * 1024),
                MAX_INSTALL_BYTES / (1024 * 1024)
            )),
            _ => Ok(()),
        }
    }
}

/// The most physical memory this process has used. Not `ru_maxrss` on Linux: that one starts at
/// the parent's size, because it survives `exec`.
fn peak_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"))?;
        line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok().map(|kib| kib * 1024)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: rusage is plain data and the pointer refers to this frame's copy.
        let usage = unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            (libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0).then_some(usage)
        }?;
        u64::try_from(usage.ru_maxrss).ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

fn serve(
    compile: fn(&str) -> Result<(Program, u64), String>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<()> {
    let text = |body: Vec<u8>| String::from_utf8(body).map_err(|_| io::ErrorKind::InvalidData);
    let Some(source) = read_frame(input, MAX_REQUEST_BYTES)? else {
        return Ok(());
    };
    let source = text(source)?;
    let before = peak_memory_bytes();
    let program = match compile(&source) {
        Ok((program, compile_us)) => {
            let memory_bytes =
                before.zip(peak_memory_bytes()).map(|(before, after)| after.saturating_sub(before));
            reply(output, &Ok::<_, String>(CompileReport { compile_us, memory_bytes }))?;
            program
        }
        Err(error) => return reply(output, &Err::<CompileReport, _>(error)),
    };
    while let Some(sample) = read_frame(input, MAX_REQUEST_BYTES)? {
        let result = execute_in_process(&program, &text(sample)?, SAMPLE_BUDGET);
        if reply(output, &result).is_err_and(|error| error.kind() == io::ErrorKind::FileTooLarge) {
            let refused = format!("VRL output exceeded {} MiB", MAX_REPLY_BYTES / (1024 * 1024));
            reply(output, &Err::<Value, _>(SampleError::NotRun(refused)))?;
        }
    }
    Ok(())
}

/// `FileTooLarge` when the body is over [`MAX_REPLY_BYTES`]; nothing was written then.
fn reply(output: &mut impl Write, result: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(result)?;
    if body.len() > MAX_REPLY_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    write_frame(output, &body)
}

// ---------------------------------------------------------------------------------------------
// The parent's side
// ---------------------------------------------------------------------------------------------

/// Limits how many jobs use workers at once. A job is a thread: one that compares two programs
/// holds two workers, and must not wait for itself or for another job in the same position.
#[derive(Default)]
struct JobGate {
    holders: Mutex<HashMap<ThreadId, Holder>>,
    freed: Condvar,
}

struct Holder {
    principal: Option<Arc<str>>,
    workers: usize,
}

/// Whether one more fits: under `limit` in total, and under the share of `principal`. Work without
/// one (the ingest node has no users) has no share.
fn has_room<'a>(
    principal: Option<&Arc<str>>,
    running: impl Iterator<Item = Option<&'a Arc<str>>> + Clone,
    limit: usize,
) -> bool {
    running.clone().count() < limit
        && (principal.is_none()
            || running.filter(|other| *other == principal).count() < share_of_one(limit))
}

struct JobPermit(ThreadId);

thread_local! {
    static OWN_THREAD: Cell<bool> = const { Cell::new(false) };
    /// For whom this thread works.
    static PRINCIPAL: RefCell<Option<Arc<str>>> = const { RefCell::new(None) };
}

/// How long this thread may wait for a slot. A thread of the async runtime's pool may not: the
/// pool is shared with every other request, and the waiting ones would use it up.
fn admission_wait() -> Duration {
    if OWN_THREAD.get() || tokio::runtime::Handle::try_current().is_err() {
        ADMISSION_WAIT
    } else {
        Duration::ZERO
    }
}

/// Why [`run_job`] has no result of the work itself.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct JobError(String);

/// [`run_job_for`] for work that no user asked for.
pub async fn run_job<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, JobError> {
    job(None, work).await
}

/// Run blocking parser work on a thread of its own, where it may wait for a worker slot.
/// `principal` names the user (or API key, or background loop) it is for: one of them gets at most
/// half of the slots, so nobody can keep the others waiting.
///
/// The work runs to its end even if the caller goes away, as with `spawn_blocking`.
pub async fn run_job_for<T: Send + 'static>(
    principal: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, JobError> {
    job(Some(principal.into()), work).await
}

/// One running [`job`].
struct JobSlot(Option<Arc<str>>);

static JOBS: Mutex<Vec<Option<Arc<str>>>> = Mutex::new(Vec::new());

impl JobSlot {
    fn acquire(principal: Option<Arc<str>>) -> Option<Self> {
        let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
        if !has_room(principal.as_ref(), jobs.iter().map(Option::as_ref), MAX_JOB_THREADS) {
            return None;
        }
        jobs.push(principal.clone());
        Some(Self(principal))
    }
}

impl Drop for JobSlot {
    fn drop(&mut self) {
        let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = jobs.iter().position(|principal| *principal == self.0) {
            jobs.swap_remove(at);
        }
    }
}

async fn job<T: Send + 'static>(
    principal: Option<Arc<str>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, JobError> {
    let slot = JobSlot::acquire(principal.clone()).ok_or_else(|| JobError(BUSY.to_string()))?;
    let runtime = tokio::runtime::Handle::current();
    let (sender, result) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("forge-job".to_string())
        .stack_size(JOB_STACK_BYTES)
        .spawn(move || {
            let _slot = slot;
            let _context = runtime.enter();
            OWN_THREAD.set(true);
            PRINCIPAL.set(principal);
            let _ = sender.send(work());
        })
        .map_err(|error| JobError(format!("the parser job could not be started: {error}")))?;
    result.await.map_err(|_| JobError("the parser job panicked".to_string()))
}

fn job_gate() -> &'static JobGate {
    static GATE: OnceLock<JobGate> = OnceLock::new();
    GATE.get_or_init(JobGate::default)
}

impl JobPermit {
    fn acquire(wait: Duration) -> Result<Self, String> {
        let gate = job_gate();
        let me = std::thread::current().id();
        let principal = PRINCIPAL.with_borrow(Clone::clone);
        let must_wait = |holders: &HashMap<ThreadId, Holder>| {
            let running = holders.values().map(|holder| holder.principal.as_ref());
            !holders.contains_key(&me) && !has_room(principal.as_ref(), running, MAX_JOBS)
        };
        let holders = gate.holders.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut holders, _) = gate
            .freed
            .wait_timeout_while(holders, wait, |holders| must_wait(holders))
            .unwrap_or_else(PoisonError::into_inner);
        if must_wait(&holders) {
            return Err(BUSY.to_string());
        }
        holders.entry(me).or_insert(Holder { principal: principal.clone(), workers: 0 }).workers += 1;
        Ok(Self(me))
    }
}

impl Drop for JobPermit {
    fn drop(&mut self) {
        let gate = job_gate();
        let mut holders = gate.holders.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(holder) = holders.get_mut(&self.0) {
            holder.workers -= 1;
            if holder.workers == 0 {
                holders.remove(&self.0);
            }
        }
        drop(holders);
        gate.freed.notify_all();
    }
}

/// Between fork and exec: the kernel kills this process when the thread that started it ends, see
/// [`spawn`]. Without it a worker outlives a service that was killed.
#[cfg(target_os = "linux")]
fn die_with_parent(parent: u32) -> io::Result<()> {
    // SAFETY: integer arguments only.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // The parent may have died before the call above.
        if libc::getppid() as u32 != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn die_with_parent(_parent: u32) -> io::Result<()> {
    Ok(())
}

/// Start `command` from one thread that lives as long as this process. [`die_with_parent`] is about
/// the *thread* that forked, and a program can outlive the job thread that compiled it.
fn spawn(command: Command) -> io::Result<Child> {
    type Start = (Command, SyncSender<io::Result<Child>>);
    static SPAWNER: Mutex<Option<std::sync::mpsc::Sender<Start>>> = Mutex::new(None);
    let (started, child) = sync_channel(1);
    {
        let mut spawner = SPAWNER.lock().unwrap_or_else(PoisonError::into_inner);
        if spawner.is_none() {
            let (sender, starts) = std::sync::mpsc::channel::<Start>();
            std::thread::Builder::new().name("vrl-spawner".to_string()).spawn(move || {
                for (mut command, started) in starts {
                    let _ = started.send(command.spawn());
                }
            })?;
            *spawner = Some(sender);
        }
        if let Some(sender) = spawner.as_ref() {
            let _ = sender.send((command, started));
        }
    }
    child.recv().map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
}

struct Worker {
    child: Child,
    requests: SyncSender<Vec<u8>>,
    replies: Receiver<io::Result<Option<Vec<u8>>>>,
    time_left: Duration,
    _permit: JobPermit,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Worker {
    fn start(executable: &Path, arguments: &[&str]) -> Result<Self, CompileError> {
        let not_checked = |error: String| CompileError::NotChecked(error);
        let permit = JobPermit::acquire(admission_wait()).map_err(not_checked)?;
        let mut command = Command::new(executable);
        command
            .arg(WORKER_ARGUMENT)
            .args(arguments)
            .env_clear()
            .env("TZ", "UTC")
            // One allocator arena, so reservations do not use up the address space, and no
            // allocator threads, which a low process limit would refuse. The services use
            // jemalloc, which reads the prefixed name; the others are for other builds.
            .env("_RJEM_MALLOC_CONF", "background_thread:false,narenas:1")
            .env("MALLOC_CONF", "background_thread:false,narenas:1")
            .env("MALLOC_ARENA_MAX", "1")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let parent = std::process::id();
            // SAFETY: only getrlimit, setrlimit, prctl and getppid run between fork and exec.
            unsafe {
                command.pre_exec(move || {
                    die_with_parent(parent)?;
                    apply_limits()
                });
            }
        }
        let unavailable = |error: io::Error| {
            tracing::error!(%error, "VRL worker could not be started");
            CompileError::NotChecked("the VRL worker could not be started".to_string())
        };
        let mut child = spawn(command).map_err(unavailable)?;
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(unavailable(io::ErrorKind::BrokenPipe.into()));
        };
        // Reads and writes block, so both have a thread. It ends with the worker: a pipe to a
        // killed process fails.
        let (requests, inbox) = sync_channel::<Vec<u8>>(1);
        let (outbox, replies) = sync_channel(1);
        let pipe = std::thread::Builder::new().name("forge-vrl-pipe".to_string()).spawn(move || {
            for request in inbox {
                let answer = write_frame(&mut stdin, &request)
                    .and_then(|()| read_frame(&mut stdout, MAX_REPLY_BYTES));
                let last = !matches!(answer, Ok(Some(_)));
                if outbox.send(answer).is_err() || last {
                    return;
                }
            }
        });
        let worker = Self { child, requests, replies, time_left: SESSION_BUDGET, _permit: permit };
        pipe.map_err(unavailable)?;
        Ok(worker)
    }

    /// The first request.
    fn compile(&mut self, source: &str) -> Result<CompileReport, CompileError> {
        match self.ask::<Result<CompileReport, String>>(source, COMPILE_DEADLINE) {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(diagnostics)) => Err(CompileError::Rejected(diagnostics)),
            Err(NoReply::Late) => Err(CompileError::NotChecked(format!(
                "VRL took longer than {}s to compile; simplify the program",
                COMPILE_DEADLINE.as_secs()
            ))),
            Err(NoReply::Gone) => Err(CompileError::NotChecked(OVER_LIMIT.to_string())),
        }
    }

    /// Send one request and wait for its reply, together at most `deadline`. After an error the
    /// worker is of no more use.
    fn ask<T: serde::de::DeserializeOwned>(
        &mut self,
        request: &str,
        deadline: Duration,
    ) -> Result<T, NoReply> {
        self.requests.send(request.as_bytes().to_vec()).map_err(|_| NoReply::Gone)?;
        match self.replies.recv_timeout(deadline) {
            Ok(Ok(Some(body))) => serde_json::from_slice(&body).map_err(|_| NoReply::Gone),
            Ok(_) | Err(RecvTimeoutError::Disconnected) => Err(NoReply::Gone),
            Err(RecvTimeoutError::Timeout) => Err(NoReply::Late),
        }
    }

    /// Outer error: the worker is of no more use. Inner: the reply for this sample.
    fn execute(&mut self, raw_sample: &str) -> Result<Result<Value, SampleError>, String> {
        if self.time_left.is_zero() {
            return Err(format!(
                "VRL exceeded its {}s time limit over all samples; simplify the program",
                SESSION_BUDGET.as_secs()
            ));
        }
        let started = Instant::now();
        let result = self.ask(raw_sample, SAMPLE_BUDGET + KILL_GRACE);
        self.time_left = self.time_left.saturating_sub(started.elapsed());
        result.map_err(|error| match error {
            NoReply::Late => budget_error(),
            NoReply::Gone => OVER_LIMIT.to_string(),
        })
    }
}

enum NoReply {
    /// The deadline passed.
    Late,
    /// The worker died.
    Gone,
}

/// Waiting for the worker blocks this thread. On an async thread, let the runtime move its other
/// tasks away first (the ingest node promotes parsers from async code).
fn off_runtime<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// How this process compiles a program that is not its own output.
pub(crate) enum Isolation {
    Worker(&'static Path),
    /// A test harness, see [`permit_in_process_for_test_harness`].
    InProcess,
}

pub(crate) fn isolation() -> Result<Isolation, CompileError> {
    match WORKER_EXECUTABLE.get() {
        Some(executable) => Ok(Isolation::Worker(executable)),
        None if cfg!(test) || IN_PROCESS_FOR_TEST_HARNESS.load(Ordering::SeqCst) => {
            Ok(Isolation::InProcess)
        }
        None => {
            tracing::error!(
                "submitted VRL refused: this process has no VRL worker (its main must call \
                 vrl_sandbox::run_worker_if_requested)"
            );
            Err(CompileError::NotChecked("VRL isolation is unavailable in this process".to_string()))
        }
    }
}

/// Compile `source` in a worker, with the function allowlist and no other check, and refuse it
/// ([`CompileError::Rejected`]) if it is invalid or takes more than [`MAX_INSTALL_BYTES`]. For the
/// ingest node, which then compiles the same source itself. Blocks: see [`run_job`].
pub fn check_installable(source: &str) -> Result<(), CompileError> {
    match compile_as_installed(source)? {
        Some(report) => report.installable().map_err(CompileError::Rejected),
        None => Ok(()),
    }
}

/// [`check_installable`] without [`MAX_INSTALL_BYTES`]; the limits of the worker itself stay. Only
/// for a program that was published before: one that has worked must not stop with an upgrade.
pub fn check_published(source: &str) -> Result<(), CompileError> {
    compile_as_installed(source).map(|_| ())
}

/// `None` where a test harness has no worker.
fn compile_as_installed(source: &str) -> Result<Option<CompileReport>, CompileError> {
    let Isolation::Worker(executable) = isolation()? else {
        return Ok(None);
    };
    off_runtime(|| Worker::start(executable, &[AS_INSTALLED_ARGUMENT])?.compile(source)).map(Some)
}

/// One submitted program in the worker that compiled it. The worker stops on drop.
pub(crate) struct IsolatedProgram {
    source: String,
    report: CompileReport,
    /// Or why the worker stopped.
    worker: Mutex<Result<Worker, String>>,
}

impl IsolatedProgram {
    pub(crate) fn compile(executable: &Path, source: &str) -> Result<Self, CompileError> {
        let (worker, report) = off_runtime(|| {
            let mut worker = Worker::start(executable, &[])?;
            let report = worker.compile(source)?;
            Ok((worker, report))
        })?;
        Ok(Self { source: source.to_string(), report, worker: Mutex::new(Ok(worker)) })
    }

    pub(crate) fn compile_us(&self) -> u64 {
        self.report.compile_us
    }

    /// End the worker and give up the source, for the one compile in this process that live ingest
    /// needs. Refused if it would take too much memory here.
    pub(crate) fn into_installable_source(self) -> Result<String, String> {
        self.report.installable().map(|()| self.source)
    }

    pub(crate) fn installable(&self) -> Result<(), String> {
        self.report.installable()
    }

    pub(crate) fn execute(&self, raw_sample: &str) -> Result<Value, SampleError> {
        off_runtime(|| {
            let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = match &mut *worker {
                Ok(running) => running.execute(raw_sample),
                Err(stopped) => return Err(SampleError::NotRun(stopped.clone())),
            };
            outcome.unwrap_or_else(|error| {
                tracing::warn!(%error, "VRL worker stopped");
                *worker = Err(error.clone());
                Err(SampleError::NotRun(error))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_compilers_own_output_counts_as_generated() {
        remember_generated(". = {}\n.a = 1\n");
        assert!(is_generated(". = {}\n.a = 1\n"));
        assert!(is_generated("\n. = {}  \r\n.a = 1"), "YAML may change line endings");
        assert!(!is_generated(". = {}\n.a = 2\n"));
        assert!(!is_generated(". = {} .a = 1"));
    }

    #[test]
    fn an_endless_loop_stops_at_the_budget() {
        let (program, _) = crate::verifier::compile_on_this_thread(
            "n = 0\nxs = split(string!(.message), \"\")\nfor_each(xs) -> |_i, _a| { for_each(xs) -> |_j, _b| { n = n + 1 } }\n.n = n",
        )
        .unwrap();
        let started = Instant::now();
        let error = execute_in_process(&program, &"x".repeat(100_000), Duration::from_millis(200))
            .unwrap_err();
        assert!(matches!(&error, SampleError::NotRun(why) if why.contains("time limit")), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_job_with_two_programs_never_waits_for_itself() {
        let first = JobPermit::acquire(Duration::ZERO).unwrap();
        let second = JobPermit::acquire(Duration::ZERO).unwrap();
        let third = JobPermit::acquire(Duration::ZERO).unwrap();
        drop((first, second, third));
    }

    #[test]
    fn one_user_gets_half_of_the_slots() {
        let [ann, bob]: [Option<Arc<str>>; 2] = [Some("user:ann".into()), Some("user:bob".into())];
        let room = |who: &Option<Arc<str>>, running: &[&Option<Arc<str>>], limit| {
            has_room(who.as_ref(), running.iter().map(|other| other.as_ref()), limit)
        };
        assert!(room(&ann, &[], MAX_JOBS));
        assert!(!room(&ann, &[&ann], MAX_JOBS), "the other slot stays free for others");
        assert!(room(&bob, &[&ann], MAX_JOBS));
        assert!(room(&None, &[&None], MAX_JOBS), "the ingest node has no users");
        assert!(!room(&bob, &[&ann, &None], MAX_JOBS));
        let half = vec![&ann; MAX_JOB_THREADS / 2];
        assert!(!room(&ann, &half, MAX_JOB_THREADS));
        assert!(room(&bob, &half, MAX_JOB_THREADS));
        assert!(room(&ann, &[], 1), "one slot is for everybody");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_job_works_for_its_user_and_gives_the_place_back() {
        let who = || PRINCIPAL.with_borrow(Clone::clone);
        assert_eq!(run_job_for("user:one", who).await.unwrap().as_deref(), Some("user:one"));
        assert_eq!(run_job(who).await.unwrap(), None);
        // The threads give their places back right after the answer.
        let started = Instant::now();
        let held = || JOBS.lock().unwrap().iter().flatten().any(|name| &**name == "user:one");
        while held() {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn only_a_job_thread_waits_for_a_slot() {
        assert_eq!(admission_wait(), Duration::ZERO);
        assert_eq!(tokio::task::spawn_blocking(admission_wait).await.unwrap(), Duration::ZERO);
        assert_eq!(run_job(admission_wait).await.unwrap(), ADMISSION_WAIT);
        assert_eq!(std::thread::spawn(admission_wait).join().unwrap(), ADMISSION_WAIT);
        assert!(run_job(|| panic!("a job that panics (expected)")).await.is_err());
    }

    /// A worker that never reads its input fills the pipe, so the write blocks as well.
    #[cfg(unix)]
    #[test]
    fn a_worker_that_reads_nothing_is_given_up_at_the_deadline() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("deaf");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut worker = Worker::start(&script, &[]).unwrap();
        let started = Instant::now();
        let reply = worker.ask::<Value>(&"x".repeat(1024 * 1024), Duration::from_millis(300));
        assert!(matches!(reply, Err(NoReply::Late)));
        drop(worker);
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }

    #[test]
    fn frames_round_trip_and_oversized_ones_are_refused() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"abc").unwrap();
        assert_eq!(read_frame(&mut wire.as_slice(), 3).unwrap().unwrap(), b"abc");
        assert!(read_frame(&mut wire.as_slice(), 2).is_err());
        assert!(read_frame(&mut [].as_slice(), 2).unwrap().is_none());
    }
}

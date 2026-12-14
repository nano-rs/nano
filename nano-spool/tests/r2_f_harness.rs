// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F: shared bounded fuzz harness (no tests in this file).
//! Included by the other `r2_f_*.rs` files via `#[path = "r2_f_harness.rs"] mod harness;`.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------------------------------
// Safety rails added after the Mac crash (v2):
//  1. A counting global allocator that aborts the process when live Rust heap exceeds a cap
//     (R2_ALLOC_CAP_MB, default 1200). The run is ALSO under systemd MemoryMax on the CT.
//  2. Every input is written to a "current input" file BEFORE it executes, so an OOM kill or
//     abort still leaves the culprit on disk (R2_CUR_DIR, default /root/r2-f).
//  3. A hang never leaks a spinning worker: the harness prints the input, flushes and aborts
//     (unless R2_MAX_HANGS allows a few leaked workers).
// ------------------------------------------------------------------------------------------
pub struct CapAlloc;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CAP: AtomicUsize = AtomicUsize::new(1200 * 1024 * 1024);

unsafe impl GlobalAlloc for CapAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let now = LIVE.fetch_add(l.size(), Ordering::Relaxed) + l.size();
        if now > CAP.load(Ordering::Relaxed) {
            let _ = std::io::stderr().write_all(
                b"\nR2-ALLOC-GUARD: live Rust heap exceeded the cap; aborting (see cur-input file)\n",
            );
            std::process::abort();
        }
        PEAK.fetch_max(now, Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        if new > l.size() {
            let now = LIVE.fetch_add(new - l.size(), Ordering::Relaxed) + (new - l.size());
            if now > CAP.load(Ordering::Relaxed) {
                let _ = std::io::stderr().write_all(
                    b"\nR2-ALLOC-GUARD: live Rust heap exceeded the cap (realloc); aborting\n",
                );
                std::process::abort();
            }
            PEAK.fetch_max(now, Ordering::Relaxed);
        } else {
            LIVE.fetch_sub(l.size() - new, Ordering::Relaxed);
        }
        System.realloc(p, l, new)
    }
}

#[global_allocator]
static GLOBAL: CapAlloc = CapAlloc;

pub fn alloc_live() -> usize {
    LIVE.load(Ordering::Relaxed)
}
pub fn alloc_peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}
pub fn alloc_reset_peak() -> usize {
    PEAK.swap(LIVE.load(Ordering::Relaxed), Ordering::Relaxed)
}
pub fn init_alloc_cap() {
    if let Some(mb) = std::env::var("R2_ALLOC_CAP_MB").ok().and_then(|s| s.parse::<usize>().ok()) {
        CAP.store(mb * 1024 * 1024, Ordering::Relaxed);
    }
}

/// Start a whole-process watchdog: abort after `secs` no matter what.
pub fn process_deadline(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        eprintln!("\nR2-WATCHDOG: process deadline of {secs}s reached; aborting");
        std::process::abort();
    });
}

fn open_cur_file() -> Option<std::fs::File> {
    let dir = std::env::var("R2_CUR_DIR").unwrap_or_else(|_| std::env::temp_dir().join("r2-f").display().to_string());
    let _ = std::fs::create_dir_all(&dir);
    let name = std::thread::current().name().unwrap_or("t").replace("::", "_");
    let path = format!("{dir}/cur-input.{}.{name}.bin", std::process::id());
    let f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&path).ok();
    if f.is_some() {
        println!("R2: current input is mirrored to {path} before each exec");
    }
    f
}

/// Deterministic xorshift64* PRNG so a printed seed always reproduces the same inputs.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % (n as u64)) as usize
        }
    }
    pub fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
    pub fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

thread_local! {
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}
static HOOK: Once = Once::new();
/// Last panic seen on a NON-fuzz thread (rayon / helper threads whose panic is re-thrown into
/// the fuzz worker without passing through the hook again).
static OTHER_PANIC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Install a panic hook that silently records `message @ file:line` for fuzz worker threads
/// (named `r2fuzz*`) and defers to the previous hook for every other thread.
pub fn install_hook() {
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let is_fuzz = std::thread::current()
                .name()
                .map(|n| n.starts_with("r2fuzz"))
                .unwrap_or(false);
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "<non-string panic>".to_string()
            };
            let loc = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "<unknown>".into());
            if !is_fuzz {
                if let Ok(mut g) = OTHER_PANIC.lock() {
                    *g = Some(format!("{loc} :: {msg} [thread {:?}]", std::thread::current().name().unwrap_or("?")));
                }
                prev(info);
                return;
            }
            LAST_PANIC.with(|c| *c.borrow_mut() = Some(format!("{loc} :: {msg}")));
        }));
    });
}

/// Normalize a panic key so messages that embed input-specific values dedupe by location.
pub fn panic_key(full: &str) -> String {
    let (loc, msg) = full.split_once(" :: ").unwrap_or((full, ""));
    let short: String = msg.chars().take(70).collect();
    // strip digits so "index 7 out of range for len 3" style messages collapse together
    let norm: String = short
        .chars()
        .map(|c| if c.is_ascii_digit() { '#' } else { c })
        .collect();
    format!("{loc} :: {norm}")
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Ok(String),
    Panic(String),
    Hang(Duration),
}

pub type Target = Arc<dyn Fn(&[u8]) -> String + Send + Sync>;

/// Runs a target on a dedicated worker thread, catching panics and detecting hangs.
pub struct Runner {
    target: Target,
    timeout: Duration,
    stack: usize,
    worker: Option<(Sender<Vec<u8>>, Receiver<Result<String, String>>)>,
    pub spawned: usize,
    pub slowest: (Duration, Vec<u8>),
    cur: Option<std::fs::File>,
    pub hangs_allowed: usize,
    /// print every input to stdout before executing it (small runs / repro runs)
    pub echo: bool,
}

impl Runner {
    pub fn new(target: Target, timeout: Duration, stack: usize) -> Self {
        install_hook();
        init_alloc_cap();
        let hangs_allowed = std::env::var("R2_MAX_HANGS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let echo = std::env::var("R2_ECHO").map(|v| v == "1").unwrap_or(false);
        Runner {
            cur: open_cur_file(),
            hangs_allowed,
            echo,
            target,
            timeout,
            stack,
            worker: None,
            spawned: 0,
            slowest: (Duration::ZERO, Vec::new()),
        }
    }

    fn spawn(&mut self) {
        let (tx_in, rx_in) = channel::<Vec<u8>>();
        let (tx_out, rx_out) = channel::<Result<String, String>>();
        let target = Arc::clone(&self.target);
        self.spawned += 1;
        std::thread::Builder::new()
            .name(format!("r2fuzz-{}", self.spawned))
            .stack_size(self.stack)
            .spawn(move || {
                while let Ok(input) = rx_in.recv() {
                    let t = Arc::clone(&target);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t(&input)));
                    let out = match res {
                        Ok(s) => Ok(s),
                        Err(_) => Err(LAST_PANIC
                            .with(|c| c.borrow_mut().take())
                            .or_else(|| OTHER_PANIC.lock().ok().and_then(|mut g| g.take()))
                            .unwrap_or_else(|| "<panic without hook record>".into())),
                    };
                    if tx_out.send(out).is_err() {
                        break;
                    }
                }
            })
            .expect("spawn fuzz worker");
        self.worker = Some((tx_in, rx_out));
    }

    pub fn run(&mut self, input: &[u8]) -> Outcome {
        if self.worker.is_none() {
            self.spawn();
        }
        if let Some(f) = self.cur.as_mut() {
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.set_len(0);
            let _ = f.write_all(input);
            let _ = f.flush();
        }
        if self.echo {
            println!("EXEC {}", dump(input));
            let _ = std::io::stdout().flush();
        }
        let started = Instant::now();
        let (tx, rx) = self.worker.as_ref().unwrap();
        tx.send(input.to_vec()).expect("worker alive");
        let res = rx.recv_timeout(self.timeout);
        let el = started.elapsed();
        if el > self.slowest.0 {
            self.slowest = (el, input.to_vec());
        }
        match res {
            Ok(Ok(s)) => Outcome::Ok(s),
            Ok(Err(p)) => Outcome::Panic(p),
            Err(RecvTimeoutError::Timeout) => {
                println!("HANG (> {:?}) on input: {}", self.timeout, dump(input));
                let _ = std::io::stdout().flush();
                if self.hangs_allowed == 0 {
                    println!("R2-WATCHDOG: aborting the process so the stuck worker cannot keep allocating");
                    let _ = std::io::stdout().flush();
                    std::process::abort();
                }
                self.hangs_allowed -= 1;
                // Abandon the stuck worker thread (it is leaked) and start a fresh one next time.
                self.worker = None;
                Outcome::Hang(el)
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.worker = None;
                Outcome::Panic("<worker thread died>".into())
            }
        }
    }
}

pub fn dump(input: &[u8]) -> String {
    let shown = &input[..input.len().min(240)];
    let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "len={} hex={}{} utf8={:?}",
        input.len(),
        hex,
        if input.len() > shown.len() { "..." } else { "" },
        String::from_utf8_lossy(shown)
    )
}

#[derive(Default)]
pub struct Findings {
    /// panic key -> (hits, shortest input, full first message)
    pub panics: BTreeMap<String, (usize, Vec<u8>, String)>,
    pub hangs: Vec<(Duration, Vec<u8>)>,
    pub execs: usize,
    pub ok: usize,
    pub outcome_classes: BTreeMap<String, usize>,
}

impl Findings {
    pub fn record(&mut self, input: &[u8], out: &Outcome) {
        self.execs += 1;
        match out {
            Outcome::Ok(class) => {
                self.ok += 1;
                *self.outcome_classes.entry(class.clone()).or_insert(0) += 1;
            }
            Outcome::Panic(full) => {
                let key = panic_key(full);
                let e = self
                    .panics
                    .entry(key)
                    .or_insert_with(|| (0, input.to_vec(), full.clone()));
                e.0 += 1;
                if input.len() < e.1.len() {
                    e.1 = input.to_vec();
                    e.2 = full.clone();
                }
            }
            Outcome::Hang(d) => {
                if self.hangs.len() < 20 {
                    self.hangs.push((*d, input.to_vec()));
                }
            }
        }
    }

    /// Shrink every recorded panic input and print a summary block.
    pub fn report(&mut self, label: &str, seed: u64, runner: &mut Runner, utf8_only: bool) {
        println!("\n===== R2-F FUZZ REPORT [{label}] seed={seed} =====");
        println!(
            "execs={} ok={} distinct_panics={} hangs={} workers_spawned={}",
            self.execs,
            self.ok,
            self.panics.len(),
            self.hangs.len(),
            runner.spawned
        );
        println!("outcome classes: {:?}", self.outcome_classes);
        println!(
            "slowest input: {:?} {}",
            runner.slowest.0,
            dump(&runner.slowest.1)
        );
        let keys: Vec<String> = self.panics.keys().cloned().collect();
        for key in keys {
            let (hits, input, full) = self.panics.get(&key).cloned().unwrap();
            let min = shrink(runner, &input, &key, utf8_only);
            println!("PANIC hits={hits} key={key}");
            println!("   first message: {}", full.chars().take(300).collect::<String>());
            println!("   minimized: {}", dump(&min));
            self.panics.get_mut(&key).unwrap().1 = min;
        }
        for (d, input) in &self.hangs {
            println!("HANG after {:?}: {}", d, dump(input));
        }
        println!("===== END [{label}] =====\n");
    }
}

/// Simple chunk-deletion shrink loop keeping the same panic key.
pub fn shrink(runner: &mut Runner, input: &[u8], key: &str, utf8_only: bool) -> Vec<u8> {
    let mut cur = input.to_vec();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut chunk = (cur.len() / 2).max(1);
    while chunk >= 1 && Instant::now() < deadline {
        let mut i = 0;
        let mut progressed = false;
        while i < cur.len() && Instant::now() < deadline {
            let end = (i + chunk).min(cur.len());
            let mut cand = cur[..i].to_vec();
            cand.extend_from_slice(&cur[end..]);
            let valid = !utf8_only || std::str::from_utf8(&cand).is_ok();
            let same = valid
                && matches!(runner.run(&cand), Outcome::Panic(ref p) if panic_key(p) == key);
            if same {
                cur = cand;
                progressed = true;
            } else {
                i += chunk;
            }
        }
        if chunk == 1 && !progressed {
            break;
        }
        if !progressed || chunk > 1 {
            chunk = if chunk == 1 { 1 } else { chunk / 2 };
        }
    }
    cur
}

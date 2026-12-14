// SPDX-License-Identifier: AGPL-3.0-or-later

//! Safe startup orphan DuckDB spill/scratch directory sweeper for `nano/spool`.
//!
//! When a container is `SIGKILL`ed or OOM-killed mid-query, Rust `Drop` destructors never run and
//! per-executor spill directories (`eng_*`, `exec_*`, `duckdb_*`, `nano_duckdb_*`, etc.) remain on
//! the scratch volume until disk pressure builds up.
//!
//! ## Multi-Process / Shared-Mount Safety
//! Two containers or processes may share a single `NANO_OCSF_SCRATCH_DIR` mount. Reclaiming
//! directories solely by boot nonce or PID is unsafe across shared mounts. Instead:
//! 1. Every live spill directory created via [`ActiveSpillDirLock::acquire`] atomically creates a
//!    temporary file, acquires an exclusive non-blocking OS advisory lock (`File::try_lock`,
//!    backed by `flock(2)` on Unix), writes owner metadata, and renames it to `.active` **while
//!    holding the lock**. Thus `.active` never exists unlocked while its owner is alive.
//! 2. On `SIGKILL` / OOM-kill / process exit, the OS kernel immediately closes the file descriptor
//!    and releases the `flock`. On the next startup sweep, `try_lock()` on `.active` succeeds
//!    immediately, proving no live process owns the directory and allowing instant reclamation.
//! 3. If a matching spill directory has **no** `.active` lockfile (legacy binary or crash before
//!    lockfile rename), the sweeper only removes it once the newest mtime of the directory and its
//!    contents exceeds `stale_grace` (`NANO_OCSF_SPILL_ORPHAN_GRACE_SECS`, default `300s`).
//! 4. Container parent directories (`duckdb_spill`, `duckdb_spill_pooled` and its lane subdirs)
//!    are traversed for orphaned leaf spill subdirs and are NEVER deleted themselves. Symlinks are
//!    never followed or removed.

use crate::query::gear2_duckdb::{process_spill_boot_id, DUCKDB_SCRATCH_DIR_ENV};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

/// Advisory lockfile placed inside every active managed DuckDB spill subdirectory.
pub const ACTIVE_SPILL_LOCK_FILENAME: &str = ".active";

/// Environment variable configuring the stale mtime grace period (seconds) for legacy/unlocked
/// orphan spill directories (default `300s`, clamped `1..=86_400`).
pub const SPILL_ORPHAN_GRACE_SECS_ENV: &str = "NANO_OCSF_SPILL_ORPHAN_GRACE_SECS";

/// Default stale grace period (seconds) for legacy spill directories without an `.active` lockfile.
pub const DEFAULT_SPILL_ORPHAN_GRACE_SECS: u64 = 300;

/// Maximum entries tracked in the process-wide `SWEPT_ROOTS` dedup set (bounds memory even if
/// callers or tests allocate many distinct temporary scratch paths).
const MAX_SWEPT_ROOTS_TRACKED: usize = 4096;

/// Maximum directory recursion depth when computing mtime / byte sizes / active-lock checks of a
/// leaf spill directory.
const MAX_LEAF_WALK_DEPTH: usize = 8;

/// Container directory names under a scratch root that hold per-executor spill subdirs and must
/// NEVER be deleted themselves (only traversed).
const SPILL_CONTAINER_DIRS: &[&str] = &["duckdb_spill", "duckdb_spill_pooled"];

/// Container directory name under a scratch root holding per-process `flock`-locked `proc_*`
/// subdirectories for ephemeral `nano_scoped_seg_*.seg` temporary segments.
pub const SCOPED_SEGS_CONTAINER_DIR: &str = "scoped_segs";

/// Fallback container directory name under `std::env::temp_dir()` when `NANO_OCSF_SCRATCH_DIR` is
/// unset or unwritable.
pub const FALLBACK_SCOPED_SEGS_CONTAINER_DIR: &str = "nano_scoped_segs";

/// Per-UID fallback container directory name under `std::env::temp_dir()` used when
/// `<temp_dir>/nano_scoped_segs` is a symlink or owned by another UID.
pub fn fallback_scoped_segs_per_uid_container_name() -> String {
    #[cfg(unix)]
    {
        format!("{FALLBACK_SCOPED_SEGS_CONTAINER_DIR}_{}", unix_geteuid())
    }
    #[cfg(not(unix))]
    {
        FALLBACK_SCOPED_SEGS_CONTAINER_DIR.to_string()
    }
}

#[inline]
fn is_fallback_scoped_segs_container_name(name: &str) -> bool {
    name == FALLBACK_SCOPED_SEGS_CONTAINER_DIR
        || name
            .strip_prefix("nano_scoped_segs_")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(unix)]
pub(crate) fn unix_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid(2)` takes no arguments and is always safe on POSIX systems.
    unsafe { geteuid() }
}

/// Platform-exact `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags` so opening `.active`
/// closes the `symlink_metadata` -> `open` symlink-swap TOCTOU window.
#[cfg(unix)]
pub(crate) fn unix_o_nofollow_flag() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        Some(0x8000)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        )
    )))]
    {
        None
    }
}

fn open_active_lock_file_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        if let Some(flag) = unix_o_nofollow_flag() {
            opts.custom_flags(flag);
        }
    }
    opts.open(path)
}

fn parse_active_lock_pid(content: &str) -> Option<u32> {
    for line in content.lines() {
        if let Some(raw) = line.trim().strip_prefix("pid=") {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if pid > 0 && pid <= i32::MAX as u32 {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn unix_kill_zero_indicates_alive(rc: i32, raw_errno: Option<i32>) -> bool {
    if rc == 0 {
        return true;
    }
    // POSIX `EPERM` = 1 (process exists, owned by another user) -> ALIVE.
    // POSIX `ESRCH` = 3 (no such process) -> DEAD.
    // Any unexpected errno fails safe as alive so live directories are never swept.
    match raw_errno {
        Some(1) => true,
        Some(3) => false,
        _ => true,
    }
}

#[cfg(unix)]
fn is_unix_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return true;
    }
    extern "C" {
        fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
    }
    // SAFETY: `kill(pid, 0)` performs an existence/permission check only and sends no signal;
    // `pid` is strictly bounded to `1..=i32::MAX` (never `0` or `-1`).
    let rc = unsafe { kill(pid as std::ffi::c_int, 0) };
    let errno = if rc == 0 {
        None
    } else {
        std::io::Error::last_os_error().raw_os_error()
    };
    unix_kill_zero_indicates_alive(rc, errno)
}

/// Read `pid=<N>` from an already-opened `.active` lockfile and return:
/// - `Some((pid, true))` if the owning PID is alive on Unix (`kill(pid, 0) == 0` or `EPERM`),
/// - `Some((pid, false))` if the owning PID is confirmed dead (`ESRCH`),
/// - `None` if no valid `pid=<N>` line could be parsed or on non-Unix platforms.
fn read_active_lock_pid_liveness(file: &mut File) -> Option<(u32, bool)> {
    let _ = file.seek(SeekFrom::Start(0));
    let mut buf = String::new();
    let _ = file.take(4096).read_to_string(&mut buf);
    let pid = parse_active_lock_pid(&buf)?;
    #[cfg(unix)]
    {
        Some((pid, is_unix_pid_alive(pid)))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

/// Per-process subdirectory prefix inside [`SCOPED_SEGS_CONTAINER_DIR`].
pub const SCOPED_SEG_PROC_DIR_PREFIX: &str = "proc_";

/// Filename prefix and suffix for ephemeral scoped segment files created by
/// `LiveSegment::allocate_private_temp_segment_path`.
pub const SCOPED_SEG_FILE_PREFIX: &str = "nano_scoped_seg_";
pub const SCOPED_SEG_FILE_SUFFIX: &str = ".seg";

/// Leaf spill subdirectory prefixes owned directly by `nano/spool` (`QueryEngine`, `DuckDbExecutor`,
/// `DuckDbConnectionPool`). Reclaimed immediately when `.active` lock is acquirable, OR after
/// `stale_grace` when unlocked and containing no active descendant locks.
const NANO_SPOOL_SPILL_PREFIXES: &[&str] = &[
    "eng_",
    "engine_",
    "exec_",
    "duckdb_",
    "nano_duckdb_",
];

/// Leaf spill subdirectory prefixes created by external callers (`ScratchQuotaManager` in
/// `nanosiem-search`). Reclaimed by `spill_cleanup` ONLY when `.active` is present and lockable
/// (proving an advisory-locked owner crashed); unlocked external directories are never touched by
/// `spill_cleanup` so legacy external leases remain exclusively governed by `ScratchQuotaManager`.
const EXTERNAL_LOCKED_ONLY_SPILL_PREFIXES: &[&str] = &[
    "cold_duckdb_",
    "heavy_duckdb_",
    "agentlane_duckdb_",
];

static LOCK_INIT_SEQ: AtomicU64 = AtomicU64::new(1);
static FLOCK_UNSUPPORTED_WARNED: AtomicBool = AtomicBool::new(false);

/// Reference-counted in-process registry of currently active spill directories (defense-in-depth
/// alongside OS `flock` so this process never sweeps a spill directory it actively owns, and a
/// failed contended second `acquire` never deregisters the existing holder).
static ACTIVE_SPILL_DIRS: LazyLock<Mutex<HashMap<PathBuf, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Roots already swept during this process lifetime by [`sweep_configured_scratch_dir_once`].
static SWEPT_ROOTS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Resolve the configured stale grace window for unlocked legacy spill directories from
/// [`SPILL_ORPHAN_GRACE_SECS_ENV`] (default `300s`, clamped `1..=86_400`).
pub fn configured_spill_orphan_grace() -> Duration {
    parse_spill_orphan_grace(std::env::var(SPILL_ORPHAN_GRACE_SECS_ENV).ok().as_deref())
}

/// Pure parser for [`SPILL_ORPHAN_GRACE_SECS_ENV`].
pub fn parse_spill_orphan_grace(raw: Option<&str>) -> Duration {
    let secs = raw
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_SPILL_ORPHAN_GRACE_SECS)
        .clamp(1, 86_400);
    Duration::from_secs(secs)
}

/// Return `true` iff `name` is a managed leaf spill subdirectory name (either `nano/spool`-owned
/// or external locked-only prefixes, and NEVER a protected container directory like `duckdb_spill`
/// or `duckdb_spill_pooled`).
#[inline]
pub fn is_managed_spill_subdir_name(name: &str) -> bool {
    if SPILL_CONTAINER_DIRS.contains(&name) {
        return false;
    }
    NANO_SPOOL_SPILL_PREFIXES
        .iter()
        .chain(EXTERNAL_LOCKED_ONLY_SPILL_PREFIXES.iter())
        .any(|prefix| name.starts_with(prefix))
}

/// Return `true` iff `name` is a `nano/spool`-owned leaf spill subdir eligible for stale-grace
/// reclamation even when no `.active` lockfile is present.
#[inline]
pub fn is_unlocked_grace_eligible_spill_name(name: &str) -> bool {
    if SPILL_CONTAINER_DIRS.contains(&name) {
        return false;
    }
    NANO_SPOOL_SPILL_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Return `true` when an `std::io::Error` from `File::try_lock()` indicates that the underlying
/// filesystem (e.g., certain NFS/FUSE mounts) does not support advisory `flock(2)` locks.
pub fn is_flock_unsupported_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        // Linux: EINVAL=22, ENOLCK=37, ENOSYS=38, EOPNOTSUPP/ENOTSUP=95
        matches!(err.raw_os_error(), Some(22 | 37 | 38 | 95))
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        // BSD/macOS: EINVAL=22, EOPNOTSUPP/ENOTSUP=45, ENOLCK=77, ENOSYS=78
        matches!(err.raw_os_error(), Some(22 | 45 | 77 | 78))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        false
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn is_active_in_process(path: &Path) -> bool {
    let canon = canonical_or_raw(path);
    let guard = ACTIVE_SPILL_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    guard.get(path).copied().unwrap_or(0) > 0 || guard.get(&canon).copied().unwrap_or(0) > 0
}

fn decrement_active_spill_keys(keys: &[PathBuf]) {
    let mut active = ACTIVE_SPILL_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    for k in keys {
        if let Some(cnt) = active.get_mut(k) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                active.remove(k);
            }
        }
    }
}

/// Return `true` if `dir` OR any non-symlink descendant directory up to `MAX_LEAF_WALK_DEPTH` is
/// currently guarded by an active in-process registration or a live OS `flock` on `.active`.
///
/// Fails safe (`true`) on unexpected I/O errors or excessive nesting depth so neither
/// `spill_cleanup` nor `ScratchQuotaManager::sweep_orphans` can ever delete a parent spill
/// directory out from under a live child executor or sibling process sharing the same mount.
pub fn dir_has_active_lock(dir: &Path) -> bool {
    dir_has_active_lock_at(dir, 0)
}

/// Return `true` if any non-symlink descendant directory strictly below `dir` holds an active
/// in-process registration or live OS `.active` lock (used when the caller already holds `dir`'s
/// own `.active` lock).
fn dir_has_active_descendant_lock(dir: &Path) -> bool {
    dir_has_active_lock_children(dir, 1)
}

fn dir_has_active_lock_at(dir: &Path, depth: usize) -> bool {
    if depth > MAX_LEAF_WALK_DEPTH {
        // Fail safe rather than blindly deleting an unexpectedly deep subtree.
        return true;
    }
    if is_active_in_process(dir) {
        return true;
    }
    let lock_path = dir.join(ACTIVE_SPILL_LOCK_FILENAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return true;
            }
            match open_active_lock_file_nofollow(&lock_path) {
                Ok(mut file) => match file.try_lock() {
                    Ok(()) => {
                        // Lock acquired => owner is gone; release immediately and still check
                        // descendants below in case a child executor is alive.
                        drop(file);
                    }
                    Err(TryLockError::WouldBlock) => return true,
                    Err(TryLockError::Error(io_err)) if is_flock_unsupported_error(&io_err) => {
                        match read_active_lock_pid_liveness(&mut file) {
                            Some((_, false)) => {
                                // Owning PID is confirmed dead (`ESRCH`); still check descendants.
                            }
                            Some((_, true)) | None => return true,
                        }
                    }
                    Err(TryLockError::Error(_)) => return true,
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return true,
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    dir_has_active_lock_children(dir, depth + 1)
}

fn dir_has_active_lock_children(dir: &Path, child_depth: usize) -> bool {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let Ok(ft) = entry.file_type() else {
            return true;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        if child_depth > MAX_LEAF_WALK_DEPTH {
            return true;
        }
        if dir_has_active_lock_at(&entry.path(), child_depth) {
            return true;
        }
    }
    false
}

fn warn_flock_unsupported_once(dir: &Path, err: &std::io::Error) {
    if !FLOCK_UNSUPPORTED_WARNED.swap(true, Ordering::AcqRel) {
        tracing::warn!(
            dir = %dir.display(),
            error = %err,
            "nano/spool scratch filesystem does not support advisory flock(2); falling back to in-process active tracking and stale-mtime grace for spill directories"
        );
    }
}

/// RAII advisory lock guarding a live DuckDB spill subdirectory (`<dir>/.active`).
///
/// While held, any concurrent startup orphan sweep (in this process or a sibling container sharing
/// the scratch mount) observes `TryLockError::WouldBlock` and skips the directory. If this process
/// is `SIGKILL`ed or OOM-killed, the OS closes the descriptor immediately so the next boot
/// reclaims the directory without waiting for `stale_grace`.
///
/// On filesystems that do not support `flock(2)` (e.g. certain NFS/FUSE mounts), acquisition falls
/// back gracefully to in-process registration plus a PID-bearing `.active` marker (`pid=<N>`)
/// checked via `kill(pid, 0)` on Unix so live `proc_*` / spill directories are never swept even
/// after `stale_grace` elapses.
pub struct ActiveSpillDirLock {
    registered_keys: Vec<PathBuf>,
    _lock_file: Option<File>,
    unlocked_active_path: Option<PathBuf>,
}

impl std::fmt::Debug for ActiveSpillDirLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveSpillDirLock")
            .field("registered_keys", &self.registered_keys)
            .field("has_os_lock", &self._lock_file.is_some())
            .finish()
    }
}

impl ActiveSpillDirLock {
    /// Create `<dir>` (if needed) and atomically acquire an exclusive advisory lock on
    /// `<dir>/.active`.
    pub fn acquire(dir: &Path) -> Result<Self> {
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                anyhow::bail!(
                    "spill directory path {} is a symlink or not a directory",
                    dir.display()
                );
            }
        }
        fs::create_dir_all(dir)
            .with_context(|| format!("create spill directory {}", dir.display()))?;
        let dir_meta = fs::symlink_metadata(dir)
            .with_context(|| format!("stat spill directory {}", dir.display()))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            anyhow::bail!(
                "spill directory path {} is a symlink or not a directory",
                dir.display()
            );
        }

        let raw_key = dir.to_path_buf();
        let canon_key = canonical_or_raw(dir);
        let mut keys = Vec::with_capacity(2);
        keys.push(raw_key.clone());
        if canon_key != raw_key {
            keys.push(canon_key.clone());
        }
        {
            let mut active = ACTIVE_SPILL_DIRS.lock().unwrap_or_else(|e| e.into_inner());
            for k in &keys {
                *active.entry(k.clone()).or_insert(0) += 1;
            }
        }

        let seq = LOCK_INIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let init_path = dir.join(format!(".active.init.{}.{seq}", std::process::id()));
        let active_path = dir.join(ACTIVE_SPILL_LOCK_FILENAME);

        let lock_res: Result<(Option<File>, Option<PathBuf>)> = (|| {
            // If `.active` already exists, lock it in place instead of overwriting its inode
            // via `rename` (which would clobber an active sibling's flock on Unix).
            if let Ok(meta) = fs::symlink_metadata(&active_path) {
                if !meta.file_type().is_file() {
                    anyhow::bail!(
                        "existing spill lock path {} is not a regular file",
                        active_path.display()
                    );
                }
                let mut f = open_active_lock_file_nofollow(&active_path)
                    .with_context(|| format!("open existing spill lock {}", active_path.display()))?;
                match f.try_lock() {
                    Ok(()) => {
                        let _ = f.set_len(0);
                        let _ = f.seek(SeekFrom::Start(0));
                        let _ = writeln!(
                            f,
                            "boot_id={}\npid={}",
                            process_spill_boot_id(),
                            std::process::id()
                        );
                        let _ = f.flush();
                        return Ok((Some(f), None));
                    }
                    Err(TryLockError::WouldBlock) => {
                        anyhow::bail!(
                            "spill directory {} is already locked by an active process",
                            dir.display()
                        );
                    }
                    Err(TryLockError::Error(io_err)) if is_flock_unsupported_error(&io_err) => {
                        warn_flock_unsupported_once(dir, &io_err);
                        if let Some((owner_pid, true)) = read_active_lock_pid_liveness(&mut f) {
                            if owner_pid != std::process::id() {
                                anyhow::bail!(
                                    "spill directory {} is already owned by live pid {owner_pid}",
                                    dir.display()
                                );
                            }
                        }
                        let _ = f.set_len(0);
                        let _ = f.seek(SeekFrom::Start(0));
                        let _ = writeln!(
                            f,
                            "boot_id={}\npid={}",
                            process_spill_boot_id(),
                            std::process::id()
                        );
                        let _ = f.flush();
                        return Ok((None, Some(active_path.clone())));
                    }
                    Err(TryLockError::Error(io_err)) => {
                        anyhow::bail!("lock spill file {}: {io_err}", active_path.display());
                    }
                }
            }

            let mut init_opts = OpenOptions::new();
            init_opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                if let Some(flag) = unix_o_nofollow_flag() {
                    init_opts.custom_flags(flag);
                }
            }
            let mut f = init_opts
                .open(&init_path)
                .with_context(|| format!("create spill lock temp file {}", init_path.display()))?;
            let flock_supported = match f.try_lock() {
                Ok(()) => true,
                Err(TryLockError::WouldBlock) => {
                    anyhow::bail!("spill lock {} unexpectedly contended", init_path.display());
                }
                Err(TryLockError::Error(io_err)) if is_flock_unsupported_error(&io_err) => {
                    warn_flock_unsupported_once(dir, &io_err);
                    false
                }
                Err(TryLockError::Error(io_err)) => {
                    anyhow::bail!("lock spill file {}: {io_err}", init_path.display());
                }
            };
            let _ = writeln!(
                f,
                "boot_id={}\npid={}",
                process_spill_boot_id(),
                std::process::id()
            );
            let _ = f.flush();
            // Prefer non-clobbering atomic `hard_link` + `unlink` so a concurrent acquirer's
            // `.active` inode is never silently replaced; fall back to `rename` only on
            // filesystems that do not support hard links.
            match fs::hard_link(&init_path, &active_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&init_path);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    anyhow::bail!(
                        "spill lock {} was created concurrently by another process",
                        active_path.display()
                    );
                }
                Err(_) => {
                    fs::rename(&init_path, &active_path).with_context(|| {
                        format!(
                            "atomically publish spill lock {} -> {}",
                            init_path.display(),
                            active_path.display()
                        )
                    })?;
                }
            }
            if flock_supported {
                Ok((Some(f), None))
            } else {
                drop(f);
                Ok((None, Some(active_path.clone())))
            }
        })();

        match lock_res {
            Ok((lock_file, unlocked_active_path)) => Ok(Self {
                registered_keys: keys,
                _lock_file: lock_file,
                unlocked_active_path,
            }),
            Err(err) => {
                let _ = fs::remove_file(&init_path);
                decrement_active_spill_keys(&keys);
                Err(err)
            }
        }
    }
}

impl Drop for ActiveSpillDirLock {
    fn drop(&mut self) {
        if let Some(ref p) = self.unlocked_active_path {
            let _ = fs::remove_file(p);
        }
        decrement_active_spill_keys(&self.registered_keys);
    }
}

/// Owned per-executor spill directory guarded by an [`ActiveSpillDirLock`].
///
/// On `Drop`, removes the directory tree **while the advisory lock is still held**, then drops
/// `_active_lock` so no concurrent sweeper can race teardown.
#[derive(Debug)]
pub struct OwnedSpillDir {
    path: PathBuf,
    _active_lock: ActiveSpillDirLock,
}

impl OwnedSpillDir {
    /// Create a fresh isolated spill directory `<base_dir>/<prefix>_<boot_id>_<seq>` and hold its
    /// `.active` advisory lock until dropped.
    pub fn create(base_dir: &Path, prefix: &str) -> Result<Self> {
        static SPILL_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SPILL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let unique = base_dir.join(format!("{prefix}_{}_{seq}", process_spill_boot_id()));
        Self::wrap_existing(unique)
    }

    /// Acquire the `.active` lock on `path` (creating it if needed) and take ownership for RAII
    /// cleanup on drop.
    pub fn wrap_existing(path: PathBuf) -> Result<Self> {
        let active_lock = ActiveSpillDirLock::acquire(&path)?;
        Ok(Self {
            path,
            _active_lock: active_lock,
        })
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for OwnedSpillDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Summary of one startup orphan spill sweep pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpillSweepReport {
    /// Matching managed spill subdirs inspected.
    pub scanned_dirs: usize,
    /// Orphaned spill subdirs removed.
    pub removed_dirs: usize,
    /// Stale unowned top-level `nano_scoped_seg_*.seg` files removed.
    pub removed_files: usize,
    /// Active spill subdirs skipped because their `.active` lock is held (or in-process active).
    pub skipped_active_lock: usize,
    /// Legacy unlocked spill subdirs (or fresh unowned scoped `.seg` files) skipped because their
    /// newest mtime is within `stale_grace`.
    pub skipped_fresh_unlocked: usize,
    /// Total bytes reclaimed across removed orphan subdirs and files.
    pub reclaimed_bytes: u64,
    /// Non-fatal filesystem errors encountered while inspecting or removing candidates.
    pub errors: usize,
}

impl SpillSweepReport {
    fn merge(&mut self, other: &SpillSweepReport) {
        self.scanned_dirs += other.scanned_dirs;
        self.removed_dirs += other.removed_dirs;
        self.removed_files += other.removed_files;
        self.skipped_active_lock += other.skipped_active_lock;
        self.skipped_fresh_unlocked += other.skipped_fresh_unlocked;
        self.reclaimed_bytes = self.reclaimed_bytes.saturating_add(other.reclaimed_bytes);
        self.errors += other.errors;
    }
}

/// Sweep orphaned per-process `proc_*` scoped-segment directories and stale unowned top-level
/// `nano_scoped_seg_*.seg` files under `scratch_root` using [`configured_spill_orphan_grace`].
pub fn sweep_orphan_scoped_seg_dirs(scratch_root: &Path) -> SpillSweepReport {
    sweep_orphan_scoped_seg_dirs_with_grace(scratch_root, configured_spill_orphan_grace())
}

/// Sweep orphaned per-process `proc_*` scoped-segment directories and stale unowned top-level
/// `nano_scoped_seg_*.seg` files under `scratch_root` with an explicit `stale_grace` window.
///
/// Accepts:
/// - `<scratch_root>` (sweeps `<scratch_root>/scoped_segs/` if present)
/// - `<scratch_root>/scoped_segs` or `<tmp>/nano_scoped_segs` directly
/// - `<scratch_root>/duckdb_spill` or `<scratch_root>/duckdb_spill_pooled` (sweeps sibling
///   `<scratch_root>/scoped_segs/` if present)
///
/// Never deletes the `scoped_segs` container itself, never deletes a `proc_*` directory whose
/// `.active` OS `flock` is held by a live process, and never follows symlinks.
pub fn sweep_orphan_scoped_seg_dirs_with_grace(
    scratch_root: &Path,
    stale_grace: Duration,
) -> SpillSweepReport {
    let mut report = SpillSweepReport::default();
    let Ok(meta) = fs::symlink_metadata(scratch_root) else {
        return report;
    };
    if !meta.file_type().is_dir() {
        return report;
    }
    let container = match scratch_root.file_name().and_then(|s| s.to_str()) {
        Some(SCOPED_SEGS_CONTAINER_DIR) => Some(scratch_root.to_path_buf()),
        Some(name) if is_fallback_scoped_segs_container_name(name) => {
            Some(scratch_root.to_path_buf())
        }
        Some(name) if SPILL_CONTAINER_DIRS.contains(&name) => scratch_root
            .parent()
            .map(|p| p.join(SCOPED_SEGS_CONTAINER_DIR)),
        _ => Some(scratch_root.join(SCOPED_SEGS_CONTAINER_DIR)),
    };
    if let Some(dir) = container {
        if fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            sweep_scoped_segs_container(&dir, stale_grace, &mut report);
        }
    }
    report
}

/// Sweep orphaned DuckDB spill subdirectories under `root` using the configured stale grace window
/// ([`configured_spill_orphan_grace`], default `300s`).
pub fn sweep_orphan_spill_dirs(root: &Path) -> SpillSweepReport {
    sweep_orphan_spill_dirs_with_grace(root, configured_spill_orphan_grace())
}

/// Sweep orphaned DuckDB spill subdirectories (and sibling/child `scoped_segs/` orphan temp
/// segment directories) under `root` with an explicit `stale_grace` window for unlocked legacy
/// directories.
///
/// Locked `.active` directories from crashed/OOM-killed processes are reclaimed immediately once
/// their OS `flock` can be acquired non-blocking, regardless of `stale_grace`.
pub fn sweep_orphan_spill_dirs_with_grace(root: &Path, stale_grace: Duration) -> SpillSweepReport {
    let mut report = SpillSweepReport::default();
    let Ok(meta) = fs::symlink_metadata(root) else {
        return report;
    };
    if !meta.file_type().is_dir() {
        return report;
    }
    let root_name = root.file_name().and_then(|s| s.to_str());
    if root_name.is_some_and(|n| {
        n == SCOPED_SEGS_CONTAINER_DIR || is_fallback_scoped_segs_container_name(n)
    }) {
        sweep_scoped_segs_container(root, stale_grace, &mut report);
        return report;
    }
    sweep_directory_level(root, stale_grace, true, &mut report);
    // If the caller passed `<scratch>/duckdb_spill` or `<scratch>/duckdb_spill_pooled` directly,
    // also inspect sibling `<scratch>/duckdb_spill_pooled/<lane>/` and `<scratch>/scoped_segs/`
    // hierarchies (real directories only, never deleting container or lane directories themselves).
    if root_name == Some("duckdb_spill") {
        if let Some(parent) = root.parent() {
            let pooled = parent.join("duckdb_spill_pooled");
            if fs::symlink_metadata(&pooled)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                sweep_directory_level(&pooled, stale_grace, false, &mut report);
                if let Ok(lanes) = fs::read_dir(&pooled) {
                    for lane in lanes.flatten() {
                        if lane.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                            sweep_directory_level(&lane.path(), stale_grace, false, &mut report);
                        }
                    }
                }
            }
            let scoped_segs = parent.join(SCOPED_SEGS_CONTAINER_DIR);
            if fs::symlink_metadata(&scoped_segs)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                sweep_scoped_segs_container(&scoped_segs, stale_grace, &mut report);
            }
        }
    } else if root_name == Some("duckdb_spill_pooled") {
        if let Some(parent) = root.parent() {
            let scoped_segs = parent.join(SCOPED_SEGS_CONTAINER_DIR);
            if fs::symlink_metadata(&scoped_segs)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                sweep_scoped_segs_container(&scoped_segs, stale_grace, &mut report);
            }
        }
    }
    report
}

fn configured_sweep_candidates(
    extra_dir: Option<&Path>,
    scratch_env: Option<&str>,
    temp_dir: &Path,
) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(6);
    if let Some(dir) = extra_dir {
        if !dir.as_os_str().is_empty() {
            candidates.push(dir.to_path_buf());
            // When `extra_dir` is a managed leaf spill dir inside a known container
            // (`duckdb_spill` / `duckdb_spill_pooled`), also sweep that container parent so
            // crashed sibling engine dirs and sibling `scoped_segs/` are reclaimed even if
            // `NANO_OCSF_SCRATCH_DIR` is unset.
            if dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(is_managed_spill_subdir_name)
            {
                if let Some(parent) = dir.parent() {
                    if parent
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|p| SPILL_CONTAINER_DIRS.contains(&p))
                    {
                        candidates.push(parent.to_path_buf());
                    } else if let Some(grandparent) = parent.parent() {
                        if grandparent
                            .file_name()
                            .and_then(|s| s.to_str())
                            == Some("duckdb_spill_pooled")
                        {
                            candidates.push(grandparent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    if let Some(trimmed) = scratch_env.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(trimmed));
    }
    // Always include `<tmp>/nano_scoped_segs` (and per-UID `<tmp>/nano_scoped_segs_<uid>` on Unix)
    // so fallback temp-segment orphans are swept on startup without ever sweeping unrelated `/tmp`
    // entries.
    let fallback_shared = temp_dir.join(FALLBACK_SCOPED_SEGS_CONTAINER_DIR);
    candidates.push(fallback_shared.clone());
    let fallback_per_uid = temp_dir.join(fallback_scoped_segs_per_uid_container_name());
    if fallback_per_uid != fallback_shared {
        candidates.push(fallback_per_uid);
    }
    candidates
}

/// Sweep `extra_dir` (if provided), `NANO_OCSF_SCRATCH_DIR` (if set), and fallback
/// `<temp_dir>/nano_scoped_segs` containers at most once per canonical root in this process
/// lifetime. Safe and cheap to invoke from `QueryEngine::new` and `DuckDbConnectionPool`
/// initialization.
pub fn sweep_configured_scratch_dir_once(extra_dir: Option<&Path>) -> SpillSweepReport {
    let mut combined = SpillSweepReport::default();
    let scratch_env = std::env::var(DUCKDB_SCRATCH_DIR_ENV).ok();
    let temp_dir = std::env::temp_dir();
    let candidates = configured_sweep_candidates(extra_dir, scratch_env.as_deref(), &temp_dir);

    for root in candidates {
        let Ok(meta) = fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let is_fallback_container = root
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(is_fallback_scoped_segs_container_name);
            if is_fallback_container && meta.uid() != unix_geteuid() {
                continue;
            }
        }
        let canon = canonical_or_raw(&root);
        let should_sweep = {
            let mut seen = SWEPT_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
            if seen.contains(&canon) {
                false
            } else {
                if seen.len() >= MAX_SWEPT_ROOTS_TRACKED {
                    seen.clear();
                }
                seen.insert(canon);
                true
            }
        };
        if !should_sweep {
            continue;
        }
        let rep = sweep_orphan_spill_dirs(&root);
        if rep.removed_dirs > 0 || rep.removed_files > 0 {
            tracing::info!(
                root = %root.display(),
                removed_dirs = rep.removed_dirs,
                removed_files = rep.removed_files,
                reclaimed_bytes = rep.reclaimed_bytes,
                skipped_active_lock = rep.skipped_active_lock,
                skipped_fresh_unlocked = rep.skipped_fresh_unlocked,
                "nano/spool startup orphan spill sweep reclaimed stale scratch dirs/files"
            );
        }
        combined.merge(&rep);
    }
    combined
}

#[inline]
fn is_scoped_seg_file_name(name: &str) -> bool {
    name.starts_with(SCOPED_SEG_FILE_PREFIX) && name.ends_with(SCOPED_SEG_FILE_SUFFIX)
}

fn sweep_scoped_segs_container(
    scoped_segs_dir: &Path,
    stale_grace: Duration,
    report: &mut SpillSweepReport,
) {
    let Ok(entries) = fs::read_dir(scoped_segs_dir) else {
        return;
    };
    for entry in entries.flatten() {
        // Use `file_type()` (`lstat`) so symlinks are NEVER followed or removed.
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if ft.is_dir() {
            if !name.starts_with(SCOPED_SEG_PROC_DIR_PREFIX) {
                continue;
            }
            report.scanned_dirs += 1;
            inspect_and_maybe_remove_locked_dir(&path, true, stale_grace, report);
        } else if ft.is_file() && is_scoped_seg_file_name(name) {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                report.errors += 1;
                continue;
            };
            let is_stale = if stale_grace.is_zero() {
                true
            } else {
                SystemTime::now()
                    .duration_since(modified)
                    .is_ok_and(|age| age >= stale_grace)
            };
            if !is_stale {
                report.skipped_fresh_unlocked += 1;
                continue;
            }
            let bytes = meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    report.removed_files += 1;
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    report.errors += 1;
                }
            }
        }
    }
}

fn sweep_directory_level(
    dir: &Path,
    stale_grace: Duration,
    descend_containers: bool,
    report: &mut SpillSweepReport,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // Use `file_type()` (`lstat`) so symlinks are NEVER followed or removed.
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        if descend_containers && name == "duckdb_spill" {
            sweep_directory_level(&path, stale_grace, false, report);
            continue;
        }
        if descend_containers && name == "duckdb_spill_pooled" {
            sweep_directory_level(&path, stale_grace, false, report);
            if let Ok(lanes) = fs::read_dir(&path) {
                for lane in lanes.flatten() {
                    if lane.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        sweep_directory_level(&lane.path(), stale_grace, false, report);
                    }
                }
            }
            continue;
        }
        if descend_containers && name == SCOPED_SEGS_CONTAINER_DIR {
            sweep_scoped_segs_container(&path, stale_grace, report);
            continue;
        }

        if !is_managed_spill_subdir_name(name) {
            continue;
        }

        report.scanned_dirs += 1;
        inspect_and_maybe_remove_spill_dir(&path, name, stale_grace, report);
    }
}

fn inspect_and_maybe_remove_spill_dir(
    path: &Path,
    name: &str,
    stale_grace: Duration,
    report: &mut SpillSweepReport,
) {
    inspect_and_maybe_remove_locked_dir(
        path,
        is_unlocked_grace_eligible_spill_name(name),
        stale_grace,
        report,
    );
}

fn inspect_flock_unsupported_active_dir(
    path: &Path,
    file: &mut File,
    stale_grace: Duration,
    report: &mut SpillSweepReport,
) {
    match read_active_lock_pid_liveness(file) {
        Some((_, true)) => {
            // Owning PID is alive (`kill(pid, 0) == 0` or `EPERM`): NEVER sweep even after
            // `stale_grace` (e.g. 300s) has elapsed!
            report.skipped_active_lock += 1;
        }
        Some((_, false)) => {
            // Owning PID is confirmed dead (`ESRCH`) locally. Guard descendants and require
            // `stale_grace` before deletion so cross-node shared mounts where PIDs differ across
            // hosts remain safe.
            if dir_has_active_descendant_lock(path) {
                report.skipped_active_lock += 1;
                return;
            }
            let Some(newest_mtime) = newest_mtime_no_follow(path, 0) else {
                report.errors += 1;
                return;
            };
            let is_stale = if stale_grace.is_zero() {
                true
            } else {
                SystemTime::now()
                    .duration_since(newest_mtime)
                    .is_ok_and(|age| age >= stale_grace)
            };
            if !is_stale {
                report.skipped_fresh_unlocked += 1;
                return;
            }
            let bytes = dir_size_bytes_no_follow(path, 0);
            match fs::remove_dir_all(path) {
                Ok(()) => {
                    report.removed_dirs += 1;
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    report.errors += 1;
                }
            }
        }
        None => {
            // Missing/unparseable PID or non-Unix fallback: fail safe.
            report.errors += 1;
        }
    }
}

fn inspect_and_maybe_remove_locked_dir(
    path: &Path,
    allow_unlocked_grace: bool,
    stale_grace: Duration,
    report: &mut SpillSweepReport,
) {
    if is_active_in_process(path) {
        report.skipped_active_lock += 1;
        return;
    }

    let lock_path = path.join(ACTIVE_SPILL_LOCK_FILENAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(lock_meta) => {
            if !lock_meta.file_type().is_file() {
                // Unexpected symlink/dir named `.active`: fail safe and skip.
                report.errors += 1;
                return;
            }
            let mut file = match open_active_lock_file_nofollow(&lock_path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    // Concurrent owner cleaned up the directory between `symlink_metadata` and `open`.
                    return;
                }
                Err(_) => {
                    report.errors += 1;
                    return;
                }
            };
            match file.try_lock() {
                Ok(()) => {
                    // Guard against removing a parent directory while any child executor inside it
                    // still holds an active advisory lock or in-process registration.
                    if dir_has_active_descendant_lock(path) {
                        report.skipped_active_lock += 1;
                        drop(file);
                        return;
                    }
                    // Advisory lock acquired: no live process owns this spill directory.
                    // Keep `file` open & locked across `remove_dir_all` so concurrent startup
                    // sweepers cannot double-delete or race on this directory.
                    let bytes = dir_size_bytes_no_follow(path, 0);
                    match fs::remove_dir_all(path) {
                        Ok(()) => {
                            report.removed_dirs += 1;
                            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            report.errors += 1;
                        }
                    }
                    drop(file);
                }
                Err(TryLockError::WouldBlock) => {
                    // Live sibling process holds the exclusive advisory lock.
                    report.skipped_active_lock += 1;
                }
                Err(TryLockError::Error(io_err)) if is_flock_unsupported_error(&io_err) => {
                    inspect_flock_unsupported_active_dir(path, &mut file, stale_grace, report);
                }
                Err(TryLockError::Error(_)) => {
                    // Fail safe on unexpected OS lock errors.
                    report.errors += 1;
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // External prefixes (`cold_duckdb_*`, `heavy_duckdb_*`, `agentlane_duckdb_*`) without
            // an `.active` lockfile are owned by legacy/external callers (`ScratchQuotaManager`);
            // leave them untouched here so we never delete an active external spill dir.
            if !allow_unlocked_grace {
                return;
            }
            // Never delete an unlocked parent directory (e.g. `engine_*`) while any child
            // (`eng_*` / `exec_*`) still holds a live `.active` lock!
            if dir_has_active_descendant_lock(path) {
                report.skipped_active_lock += 1;
                return;
            }
            // Legacy `nano/spool` spill directory (or process died before `.active` publish).
            // Reclaim ONLY when the newest mtime across the directory and its contents exceeds
            // `stale_grace` so an active legacy sibling writing spill blocks is never disturbed.
            let Some(newest_mtime) = newest_mtime_no_follow(path, 0) else {
                report.errors += 1;
                return;
            };
            let is_stale = if stale_grace.is_zero() {
                true
            } else {
                SystemTime::now()
                    .duration_since(newest_mtime)
                    .is_ok_and(|age| age >= stale_grace)
            };
            if !is_stale {
                report.skipped_fresh_unlocked += 1;
                return;
            }
            let bytes = dir_size_bytes_no_follow(path, 0);
            match fs::remove_dir_all(path) {
                Ok(()) => {
                    report.removed_dirs += 1;
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    report.errors += 1;
                }
            }
        }
        Err(_) => {
            report.errors += 1;
        }
    }
}

fn dir_size_bytes_no_follow(dir: &Path, depth: usize) -> u64 {
    if depth > MAX_LEAF_WALK_DEPTH {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes_no_follow(&entry.path(), depth + 1));
        } else if ft.is_file() {
            if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                if meta.file_type().is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

fn newest_mtime_no_follow(dir: &Path, depth: usize) -> Option<SystemTime> {
    if depth > MAX_LEAF_WALK_DEPTH {
        return None;
    }
    let mut newest = fs::symlink_metadata(dir).ok()?.modified().ok()?;
    let Ok(entries) = fs::read_dir(dir) else {
        return Some(newest);
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if let Some(sub) = newest_mtime_no_follow(&entry.path(), depth + 1) {
                if sub > newest {
                    newest = sub;
                }
            }
        } else if let Ok(meta) = fs::symlink_metadata(entry.path()) {
            if let Ok(mt) = meta.modified() {
                if mt > newest {
                    newest = mt;
                }
            }
        }
    }
    Some(newest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::gear1::QueryEngine;
    use crate::query::gear2_duckdb::{DuckDbConfig, DuckDbConnectionPool};
    use tempfile::tempdir;

    #[test]
    fn parse_grace_env_defaults_and_clamps() {
        assert_eq!(parse_spill_orphan_grace(None), Duration::from_secs(300));
        assert_eq!(parse_spill_orphan_grace(Some("")), Duration::from_secs(300));
        assert_eq!(parse_spill_orphan_grace(Some("0")), Duration::from_secs(300));
        assert_eq!(
            parse_spill_orphan_grace(Some("bad")),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_spill_orphan_grace(Some("45")),
            Duration::from_secs(45)
        );
        assert_eq!(
            parse_spill_orphan_grace(Some("9999999")),
            Duration::from_secs(86_400)
        );
    }

    #[test]
    fn managed_prefix_matching_protects_container_dirs_and_unrelated_dirs() {
        assert!(is_managed_spill_subdir_name("eng_b12345678_1"));
        assert!(is_managed_spill_subdir_name("engine_b12345678_2"));
        assert!(is_managed_spill_subdir_name("exec_b12345678_3"));
        assert!(is_managed_spill_subdir_name("duckdb_tmp_99"));
        assert!(is_managed_spill_subdir_name("nano_duckdb_42"));
        assert!(is_managed_spill_subdir_name("cold_duckdb_b12345678_1"));

        // Container directories MUST NOT be treated as deletable leaf spill dirs.
        assert!(!is_managed_spill_subdir_name("duckdb_spill"));
        assert!(!is_managed_spill_subdir_name("duckdb_spill_pooled"));

        // Non-spill user/data directories MUST NEVER match.
        assert!(!is_managed_spill_subdir_name("wal"));
        assert!(!is_managed_spill_subdir_name("segments"));
        assert!(!is_managed_spill_subdir_name("cold_cache"));
        assert!(!is_managed_spill_subdir_name("custom_data"));
    }

    #[test]
    fn crash_leftover_with_released_active_lock_is_reclaimed_immediately() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // Simulate 4 crashed spill directories whose `.active` advisory locks were released
        // by the OS kernel on SIGKILL/OOM-kill (even though mtime is 0 seconds old!).
        let crashed_names = [
            "eng_bdeadbeef_1",
            "exec_bdeadbeef_2",
            "duckdb_crashed_3",
            "nano_duckdb_4",
        ];
        for name in &crashed_names {
            let dir = root.join(name);
            let lock = ActiveSpillDirLock::acquire(&dir).unwrap();
            fs::write(dir.join("duckdb_temp_storage_0.tmp"), vec![0xAB; 4096]).unwrap();
            // Drop ONLY the lock (NOT removing the directory) to simulate SIGKILL / OOM-kill.
            drop(lock);
            assert!(dir.is_dir());
            assert!(dir.join(ACTIVE_SPILL_LOCK_FILENAME).is_file());
        }

        // Unrelated directory must remain completely untouched.
        let keep_dir = root.join("cold_cache");
        fs::create_dir_all(&keep_dir).unwrap();
        fs::write(keep_dir.join("important.parquet"), b"keep-me").unwrap();

        // Sweep with a long 1-hour grace period: crashed locked dirs still reclaim immediately!
        let rep = sweep_orphan_spill_dirs_with_grace(root, Duration::from_secs(3600));
        assert_eq!(rep.scanned_dirs, 4);
        assert_eq!(rep.removed_dirs, 4);
        assert_eq!(rep.skipped_active_lock, 0);
        assert_eq!(rep.skipped_fresh_unlocked, 0);
        assert_eq!(rep.errors, 0);
        assert!(rep.reclaimed_bytes >= 4 * 4096);

        for name in &crashed_names {
            assert!(
                !root.join(name).exists(),
                "crashed spill dir {name} should be reclaimed"
            );
        }
        assert!(keep_dir.join("important.parquet").is_file());
    }

    #[test]
    fn active_sibling_flock_is_never_deleted_even_with_zero_grace() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // 1. Simulate an EXTERNAL sibling process holding an OS flock on `.active`
        //    (deliberately bypassing `ACTIVE_SPILL_DIRS` to prove kernel `flock` alone protects it!).
        let sibling_dir = root.join("eng_bsibling99_1");
        fs::create_dir_all(&sibling_dir).unwrap();
        let sibling_spill = sibling_dir.join("duckdb_temp_storage_0.tmp");
        fs::write(&sibling_spill, vec![0x55; 2048]).unwrap();
        let sibling_lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(sibling_dir.join(ACTIVE_SPILL_LOCK_FILENAME))
            .unwrap();
        sibling_lock_file
            .try_lock()
            .expect("sibling acquires advisory lock");

        // 2. Also hold an in-process `OwnedSpillDir`.
        let local_owned = OwnedSpillDir::create(root, "exec").unwrap();
        fs::write(local_owned.path().join("spill.tmp"), vec![0x77; 1024]).unwrap();

        // Also verify `ActiveSpillDirLock::acquire` on an already-locked dir fails cleanly
        // without clobbering the sibling's `.active` inode OR deregistering an in-process holder!
        assert!(
            ActiveSpillDirLock::acquire(&sibling_dir).is_err(),
            "acquiring lock on a sibling-locked dir must fail without replacing .active"
        );
        assert!(
            ActiveSpillDirLock::acquire(local_owned.path()).is_err(),
            "second in-process acquire on already-locked dir must fail cleanly"
        );
        assert!(
            is_active_in_process(local_owned.path()),
            "failed second acquire must NOT remove existing holder from ACTIVE_SPILL_DIRS"
        );

        // Sweep even with Duration::ZERO: BOTH live dirs MUST survive untouched!
        let rep = sweep_orphan_spill_dirs_with_grace(root, Duration::ZERO);
        assert_eq!(rep.scanned_dirs, 2);
        assert_eq!(rep.removed_dirs, 0);
        assert_eq!(rep.skipped_active_lock, 2);
        assert!(sibling_dir.is_dir());
        assert!(sibling_spill.is_file());
        assert!(local_owned.path().is_dir());

        // Now simulate sibling SIGKILL (OS closes fd and releases flock): next sweep reclaims ONLY
        // the dead sibling dir while still preserving `local_owned`.
        drop(sibling_lock_file);
        let rep2 = sweep_orphan_spill_dirs_with_grace(root, Duration::from_secs(3600));
        assert_eq!(rep2.scanned_dirs, 2);
        assert_eq!(rep2.removed_dirs, 1);
        assert_eq!(rep2.skipped_active_lock, 1);
        assert!(!sibling_dir.exists());
        assert!(local_owned.path().is_dir());

        // Dropping `local_owned` cleans up cleanly on normal exit.
        let local_path = local_owned.path().to_path_buf();
        drop(local_owned);
        assert!(!local_path.exists());
    }

    #[test]
    fn legacy_unlocked_spill_dir_respects_stale_grace_and_protects_containers() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // Create container layout: `<root>/duckdb_spill/` and `<root>/duckdb_spill_pooled/interactive/`
        let spill_container = root.join("duckdb_spill");
        let pooled_lane = root.join("duckdb_spill_pooled").join("interactive");
        fs::create_dir_all(&spill_container).unwrap();
        fs::create_dir_all(&pooled_lane).unwrap();

        // Fresh legacy unlocked spill dir inside `duckdb_spill/` (no `.active` file)
        let fresh_legacy = spill_container.join("duckdb_legacy_1");
        fs::create_dir_all(&fresh_legacy).unwrap();
        fs::write(fresh_legacy.join("block.tmp"), b"in-flight").unwrap();

        // Crashed locked spill dir inside `duckdb_spill_pooled/interactive/`
        let crashed_pooled = pooled_lane.join("exec_b00001111_5");
        {
            let _lock = ActiveSpillDirLock::acquire(&crashed_pooled).unwrap();
            fs::write(crashed_pooled.join("spill.tmp"), vec![1u8; 512]).unwrap();
        }

        // With 300s grace: crashed locked dir inside pooled lane is reclaimed immediately,
        // fresh unlocked legacy dir is spared, and container directories themselves survive!
        let rep = sweep_orphan_spill_dirs_with_grace(root, Duration::from_secs(300));
        assert_eq!(rep.scanned_dirs, 2);
        assert_eq!(rep.removed_dirs, 1);
        assert_eq!(rep.skipped_fresh_unlocked, 1);
        assert!(!crashed_pooled.exists());
        assert!(fresh_legacy.is_dir());
        assert!(spill_container.is_dir());
        assert!(pooled_lane.is_dir());

        // Once stale grace elapses (simulated with Duration::ZERO), legacy dir is reclaimed too,
        // while container directories STILL remain intact!
        let rep2 = sweep_orphan_spill_dirs_with_grace(root, Duration::ZERO);
        assert_eq!(rep2.removed_dirs, 1);
        assert!(!fresh_legacy.exists());
        assert!(spill_container.is_dir());
        assert!(pooled_lane.is_dir());

        // Passing `<root>/duckdb_spill` directly also sweeps crashed subdirs under sibling
        // `<root>/duckdb_spill_pooled/<lane>/`.
        let crashed_sibling = pooled_lane.join("exec_b22223333_7");
        {
            let _lock = ActiveSpillDirLock::acquire(&crashed_sibling).unwrap();
            fs::write(crashed_sibling.join("spill.tmp"), vec![2u8; 256]).unwrap();
        }
        let rep3 = sweep_orphan_spill_dirs_with_grace(&spill_container, Duration::from_secs(300));
        assert_eq!(rep3.removed_dirs, 1);
        assert!(!crashed_sibling.exists());
        assert!(pooled_lane.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_matching_spill_prefix_are_never_followed_or_deleted() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let victim = tmp.path().join("important_victim_dir");
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("secret.txt"), b"must-survive").unwrap();

        let link = scratch.join("eng_symlink_trap");
        symlink(&victim, &link).unwrap();

        let rep = sweep_orphan_spill_dirs_with_grace(&scratch, Duration::ZERO);
        assert_eq!(rep.removed_dirs, 0);
        assert!(victim.join("secret.txt").is_file());
        assert!(fs::symlink_metadata(&link).is_ok());
    }

    #[test]
    fn query_engine_and_pool_startup_sweep_reclaim_orphans_and_preserve_live_executors() {
        let tmp = tempdir().unwrap();
        let spill_root = tmp.path().join("scratch_root");
        fs::create_dir_all(&spill_root).unwrap();

        // Plant a crashed orphan spill dir before `QueryEngine::new`.
        let orphan = spill_root.join("eng_bfeedface_9");
        {
            let _lock = ActiveSpillDirLock::acquire(&orphan).unwrap();
            fs::write(orphan.join("leftover.tmp"), vec![0xEE; 1024]).unwrap();
        }
        assert!(orphan.is_dir());

        // Constructing `QueryEngine` sweeps the configured temp_directory automatically.
        let _engine = QueryEngine::new(DuckDbConfig {
            temp_directory: Some(spill_root.clone()),
            ..DuckDbConfig::default()
        });
        assert!(
            !orphan.exists(),
            "QueryEngine::new must sweep crashed orphan spill dirs on startup"
        );

        // Now borrow a live pooled executor from `DuckDbConnectionPool` and verify its
        // per-executor spill dir carries `.active` and survives a concurrent sweep!
        let pool = DuckDbConnectionPool::new(2);
        let conn = pool
            .acquire_stream(DuckDbConfig {
                temp_directory: Some(spill_root.clone()),
                ..DuckDbConfig::default()
            })
            .unwrap();
        let exec_dir = conn.executor().config().temp_directory.clone().unwrap();
        assert!(exec_dir.is_dir());
        assert!(exec_dir.join(ACTIVE_SPILL_LOCK_FILENAME).is_file());

        // Plant another crashed orphan beside the live pooled executor and run an explicit sweep.
        let orphan2 = spill_root.join("exec_bcafebabe_1");
        {
            let _lock = ActiveSpillDirLock::acquire(&orphan2).unwrap();
            fs::write(orphan2.join("stale.tmp"), b"old").unwrap();
        }

        let rep = sweep_orphan_spill_dirs_with_grace(&spill_root, Duration::ZERO);
        assert_eq!(rep.removed_dirs, 1);
        assert_eq!(rep.skipped_active_lock, 1);
        assert!(!orphan2.exists());
        assert!(
            exec_dir.is_dir(),
            "live pooled executor spill dir must survive concurrent sweep"
        );

        // Dropping the lease + clearing pool removes the executor spill dir cleanly.
        drop(conn);
        pool.clear();
        assert!(!exec_dir.exists());
    }

    #[test]
    fn unlocked_parent_spill_dir_with_live_locked_child_survives_zero_grace_sweep() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // Simulate a legacy/unlocked `engine_*` parent directory containing a live locked
        // `eng_*` child held by an external sibling process (bypassing `ACTIVE_SPILL_DIRS`).
        let parent_dir = root.join("engine_bdeadbeef_1");
        let child_dir = parent_dir.join("eng_bdeadbeef_2");
        fs::create_dir_all(&child_dir).unwrap();
        let child_spill = child_dir.join("spill.tmp");
        fs::write(&child_spill, vec![0x33; 1024]).unwrap();
        let child_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(child_dir.join(ACTIVE_SPILL_LOCK_FILENAME))
            .unwrap();
        child_lock.try_lock().expect("child holds OS flock");

        assert!(dir_has_active_lock(&parent_dir));

        // Even with Duration::ZERO, sweeping `root` MUST NOT delete `parent_dir` while `child_dir`
        // holds an active `.active` lock!
        let rep = sweep_orphan_spill_dirs_with_grace(root, Duration::ZERO);
        assert_eq!(rep.scanned_dirs, 1);
        assert_eq!(rep.removed_dirs, 0);
        assert_eq!(rep.skipped_active_lock, 1);
        assert!(parent_dir.is_dir());
        assert!(child_spill.is_file());

        // Once the child releases its flock (process exit/SIGKILL), `parent_dir` is reclaimed.
        drop(child_lock);
        assert!(!dir_has_active_lock(&parent_dir));
        let rep2 = sweep_orphan_spill_dirs_with_grace(root, Duration::ZERO);
        assert_eq!(rep2.removed_dirs, 1);
        assert!(!parent_dir.exists());
    }

    #[test]
    fn external_unlocked_prefixes_are_preserved_while_crashed_locked_external_dirs_reclaim() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // External unlocked dirs (created by legacy ScratchQuotaManager without `.active`) MUST
        // NOT be deleted by `spill_cleanup` even with Duration::ZERO.
        let unlocked_cold = root.join("cold_duckdb_b11112222_1");
        let unlocked_heavy = root.join("heavy_duckdb_b11112222_2");
        let unlocked_agent = root.join("agentlane_duckdb_b11112222_3");
        for d in [&unlocked_cold, &unlocked_heavy, &unlocked_agent] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("temp.tmp"), b"live-external").unwrap();
        }

        // Crashed external dir WITH a released `.active` lock IS reclaimed immediately.
        let crashed_locked_cold = root.join("cold_duckdb_bdeadbeef_4");
        {
            let _lock = ActiveSpillDirLock::acquire(&crashed_locked_cold).unwrap();
            fs::write(crashed_locked_cold.join("spill.tmp"), vec![0xAA; 512]).unwrap();
        }

        let rep = sweep_orphan_spill_dirs_with_grace(root, Duration::ZERO);
        assert_eq!(rep.scanned_dirs, 4);
        assert_eq!(rep.removed_dirs, 1);
        assert!(!crashed_locked_cold.exists());
        assert!(unlocked_cold.is_dir());
        assert!(unlocked_heavy.is_dir());
        assert!(unlocked_agent.is_dir());
    }

    #[test]
    fn query_engine_with_managed_engine_temp_dir_locks_and_survives_zero_grace_sweep() {
        let tmp = tempdir().unwrap();
        let spill_container = tmp.path().join("duckdb_spill");
        fs::create_dir_all(&spill_container).unwrap();

        // Plant a crashed sibling engine dir beside our new `QueryEngine`'s temp dir.
        let crashed_sibling = spill_container.join("engine_bdeadbeef_1");
        {
            let _lock = ActiveSpillDirLock::acquire(&crashed_sibling).unwrap();
            fs::write(crashed_sibling.join("leftover.tmp"), vec![0xBB; 1024]).unwrap();
        }

        let live_engine_dir = spill_container.join("engine_b12345678_2");
        let engine = QueryEngine::new(DuckDbConfig {
            temp_directory: Some(live_engine_dir.clone()),
            ..DuckDbConfig::default()
        });
        assert!(
            live_engine_dir.join(ACTIVE_SPILL_LOCK_FILENAME).is_file(),
            "QueryEngine::new must acquire .active lock on managed engine_* temp_directory"
        );
        assert!(
            !crashed_sibling.exists(),
            "QueryEngine::new startup sweep should reclaim crashed sibling under duckdb_spill/"
        );

        // Explicit zero-grace sweep of `duckdb_spill` MUST preserve the live `QueryEngine` dir.
        let rep = sweep_orphan_spill_dirs_with_grace(&spill_container, Duration::ZERO);
        assert_eq!(rep.removed_dirs, 0);
        assert_eq!(rep.skipped_active_lock, 1);
        assert!(live_engine_dir.is_dir());

        // After `QueryEngine` drops, its `.active` lock is released and sweep reclaims it.
        drop(engine);
        let rep2 = sweep_orphan_spill_dirs_with_grace(&spill_container, Duration::from_secs(3600));
        assert_eq!(rep2.removed_dirs, 1);
        assert!(!live_engine_dir.exists());
    }

    #[test]
    fn isolated_executor_eng_dir_holds_active_lock_and_survives_concurrent_sweep() {
        use crate::query::gear2_duckdb::DuckDbExecutor;

        let tmp = tempdir().unwrap();
        let base_dir = tmp.path().join("engine_base");
        fs::create_dir_all(&base_dir).unwrap();

        let exec = DuckDbExecutor::open_with_isolated_temp_dir(DuckDbConfig {
            temp_directory: Some(base_dir.clone()),
            ..DuckDbConfig::default()
        })
        .unwrap();
        let eng_dir = exec.config().temp_directory.clone().unwrap();
        assert!(eng_dir.is_dir());
        assert!(
            eng_dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("eng_")),
            "isolated executor must create eng_* subdir: {}",
            eng_dir.display()
        );
        assert!(
            eng_dir.join(ACTIVE_SPILL_LOCK_FILENAME).is_file(),
            "rc.7 isolated eng_* dir must hold .active lock"
        );

        // Zero-grace sweep of `base_dir` MUST spare the live `eng_*` subdir.
        let rep = sweep_orphan_spill_dirs_with_grace(&base_dir, Duration::ZERO);
        assert_eq!(rep.removed_dirs, 0);
        assert_eq!(rep.skipped_active_lock, 1);
        assert!(eng_dir.is_dir());

        drop(exec);
        assert!(!eng_dir.exists(), "OwnedSpillDir must clean up eng_* dir on drop");
    }

    #[test]
    fn flock_unsupported_error_classifier_matches_platform_errnos() {
        assert!(is_flock_unsupported_error(&std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported"
        )));
        assert!(is_flock_unsupported_error(
            &std::io::Error::from_raw_os_error(22)
        )); // EINVAL on both Linux and macOS
        #[cfg(target_os = "macos")]
        {
            assert!(is_flock_unsupported_error(
                &std::io::Error::from_raw_os_error(45)
            )); // EOPNOTSUPP
            assert!(is_flock_unsupported_error(
                &std::io::Error::from_raw_os_error(78)
            )); // ENOSYS
        }
        #[cfg(target_os = "linux")]
        {
            assert!(is_flock_unsupported_error(
                &std::io::Error::from_raw_os_error(95)
            )); // EOPNOTSUPP
            assert!(is_flock_unsupported_error(
                &std::io::Error::from_raw_os_error(38)
            )); // ENOSYS
        }
        assert!(!is_flock_unsupported_error(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "eacces"
        )));
    }

    #[test]
    fn scoped_segs_orphan_sweep_reclaims_dead_proc_dirs_and_preserves_live_flocks() {
        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch_root");
        let duckdb_spill = scratch.join("duckdb_spill");
        let scoped_segs = scratch.join(SCOPED_SEGS_CONTAINER_DIR);
        fs::create_dir_all(&duckdb_spill).unwrap();
        fs::create_dir_all(&scoped_segs).unwrap();

        // 1. Crashed process dir with released `.active` lock and leftover temp `.seg` file.
        let dead_proc = scoped_segs.join("proc_42_bdeadbeef_1");
        {
            let _lock = ActiveSpillDirLock::acquire(&dead_proc).unwrap();
            fs::write(dead_proc.join("nano_scoped_seg_42_abc.seg"), vec![0xCD; 4096]).unwrap();
        }

        // 2. Live external sibling process dir holding ONLY an OS flock (bypassing in-process map).
        let live_sibling = scoped_segs.join("proc_99_bsibling1_1");
        fs::create_dir_all(&live_sibling).unwrap();
        let sibling_seg = live_sibling.join("nano_scoped_seg_99_def.seg");
        fs::write(&sibling_seg, vec![0x11; 2048]).unwrap();
        let sibling_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(live_sibling.join(ACTIVE_SPILL_LOCK_FILENAME))
            .unwrap();
        sibling_lock.try_lock().expect("sibling acquires flock");

        // 3. Live in-process locked `proc_*` dir.
        let live_local = scoped_segs.join("proc_100_blocal1_1");
        let local_lock = ActiveSpillDirLock::acquire(&live_local).unwrap();
        let local_seg = live_local.join("nano_scoped_seg_100_ghi.seg");
        fs::write(&local_seg, vec![0x22; 1024]).unwrap();

        // 4. Unowned top-level `nano_scoped_seg_*.seg` file + unrelated files/dirs.
        let orphan_top_seg = scoped_segs.join("nano_scoped_seg_77_top.seg");
        fs::write(&orphan_top_seg, vec![0x33; 512]).unwrap();
        let keep_file = scoped_segs.join("unrelated.seg");
        fs::write(&keep_file, b"keep-me").unwrap();
        let keep_dir = scoped_segs.join("unrelated_dir");
        fs::create_dir_all(&keep_dir).unwrap();

        // Sweep via sibling `duckdb_spill` with 1h grace:
        // - `dead_proc` reclaims immediately despite long grace.
        // - `live_sibling` and `live_local` survive.
        // - fresh top-level `orphan_top_seg` is spared within grace.
        let rep = sweep_orphan_spill_dirs_with_grace(&duckdb_spill, Duration::from_secs(3600));
        assert_eq!(rep.scanned_dirs, 3);
        assert_eq!(rep.removed_dirs, 1);
        assert_eq!(rep.removed_files, 0);
        assert_eq!(rep.skipped_active_lock, 2);
        assert_eq!(rep.skipped_fresh_unlocked, 1);
        assert!(rep.reclaimed_bytes >= 4096);
        assert!(!dead_proc.exists());
        assert!(live_sibling.is_dir());
        assert!(sibling_seg.is_file());
        assert!(live_local.is_dir());
        assert!(local_seg.is_file());
        assert!(orphan_top_seg.is_file());
        assert!(keep_file.is_file());
        assert!(keep_dir.is_dir());
        assert!(scoped_segs.is_dir());

        // Zero-grace sweep reclaims the stale unowned top-level `.seg` file while STILL sparing
        // both live locked `proc_*` dirs and all unrelated entries.
        let rep2 = sweep_orphan_scoped_seg_dirs_with_grace(&scratch, Duration::ZERO);
        assert_eq!(rep2.removed_dirs, 0);
        assert_eq!(rep2.removed_files, 1);
        assert_eq!(rep2.skipped_active_lock, 2);
        assert!(rep2.reclaimed_bytes >= 512);
        assert!(!orphan_top_seg.exists());
        assert!(live_sibling.is_dir());
        assert!(live_local.is_dir());
        assert!(keep_file.is_file());
        assert!(keep_dir.is_dir());
        assert!(scoped_segs.is_dir());

        // Simulate sibling SIGKILL (OS closes fd / releases flock): next sweep reclaims ONLY the
        // dead sibling dir, while `live_local` stays protected.
        drop(sibling_lock);
        let rep3 = sweep_orphan_scoped_seg_dirs_with_grace(&scratch, Duration::from_secs(3600));
        assert_eq!(rep3.removed_dirs, 1);
        assert_eq!(rep3.skipped_active_lock, 1);
        assert!(!live_sibling.exists());
        assert!(live_local.is_dir());

        drop(local_lock);
        let rep4 = sweep_orphan_scoped_seg_dirs_with_grace(&scratch, Duration::from_secs(3600));
        assert_eq!(rep4.removed_dirs, 1);
        assert!(!live_local.exists());
        assert!(scoped_segs.is_dir());
    }

    #[test]
    fn startup_sweep_configured_scratch_dir_once_reclaims_sibling_scoped_segs() {
        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch_startup");
        let duckdb_spill = scratch.join("duckdb_spill");
        let scoped_segs = scratch.join(SCOPED_SEGS_CONTAINER_DIR);
        fs::create_dir_all(&duckdb_spill).unwrap();
        fs::create_dir_all(&scoped_segs).unwrap();

        let dead_proc = scoped_segs.join("proc_1_b00112233_1");
        {
            let _lock = ActiveSpillDirLock::acquire(&dead_proc).unwrap();
            fs::write(dead_proc.join("nano_scoped_seg_1_xyz.seg"), vec![0xEE; 2048]).unwrap();
        }
        assert!(dead_proc.is_dir());

        // Passing `<scratch>/duckdb_spill` (as `QueryEngine::new` does) sweeps sibling
        // `<scratch>/scoped_segs/` on startup.
        let rep = sweep_configured_scratch_dir_once(Some(&duckdb_spill));
        assert_eq!(rep.removed_dirs, 1);
        assert!(!dead_proc.exists());
        assert!(scoped_segs.is_dir());
    }

    #[test]
    fn configured_sweep_candidates_include_fallback_scoped_segs_never_raw_tmp() {
        let tmp = tempdir().unwrap();
        let fake_tmp = tmp.path();
        let cands = configured_sweep_candidates(None, None, fake_tmp);
        let shared = fake_tmp.join(FALLBACK_SCOPED_SEGS_CONTAINER_DIR);
        assert!(
            cands.contains(&shared),
            "startup sweep must include <tmp>/nano_scoped_segs"
        );
        assert!(
            !cands.contains(&fake_tmp.to_path_buf()),
            "startup sweep must NEVER sweep raw <tmp> root"
        );
        #[cfg(unix)]
        {
            let per_uid = fake_tmp.join(fallback_scoped_segs_per_uid_container_name());
            assert!(
                cands.contains(&per_uid),
                "startup sweep must also include per-UID fallback container"
            );
        }

        // Plant orphans in both fallback containers and an unrelated sibling in fake_tmp.
        let unrelated = fake_tmp.join("unrelated_user_file.txt");
        fs::write(&unrelated, b"untouched").unwrap();
        for container in [
            shared.clone(),
            fake_tmp.join(fallback_scoped_segs_per_uid_container_name()),
        ] {
            let dead = container.join("proc_77_bdeadbeef_1");
            {
                let _lock = ActiveSpillDirLock::acquire(&dead).unwrap();
                fs::write(dead.join("nano_scoped_seg_77_abc.seg"), vec![0xAA; 1024]).unwrap();
            }
            let rep = sweep_orphan_spill_dirs_with_grace(&container, Duration::from_secs(3600));
            assert_eq!(rep.removed_dirs, 1);
            assert!(!dead.exists());
            assert!(container.is_dir());
        }
        assert!(unrelated.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn open_active_lock_nofollow_rejects_symlink_swap() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let victim = tmp.path().join("victim_file.txt");
        fs::write(&victim, b"secret-content").unwrap();

        let dir = tmp.path().join("eng_bsymlink_1");
        fs::create_dir_all(&dir).unwrap();
        let active_link = dir.join(ACTIVE_SPILL_LOCK_FILENAME);
        symlink(&victim, &active_link).unwrap();

        assert!(
            open_active_lock_file_nofollow(&active_link).is_err(),
            "O_NOFOLLOW must refuse opening a symlinked .active file"
        );
        assert!(
            ActiveSpillDirLock::acquire(&dir).is_err(),
            "acquire must refuse a symlinked .active target"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"secret-content");

        let dir_link = tmp.path().join("eng_bdirlink_1");
        let target_dir = tmp.path().join("target_real_dir");
        fs::create_dir_all(&target_dir).unwrap();
        symlink(&target_dir, &dir_link).unwrap();
        assert!(
            ActiveSpillDirLock::acquire(&dir_link).is_err(),
            "acquire must reject symlink directory paths"
        );
    }

    #[cfg(unix)]
    #[test]
    fn flock_unsupported_pid_liveness_protects_live_pid_and_reclaims_dead_pid() {
        assert_eq!(parse_active_lock_pid("boot_id=b1\npid=4242\n"), Some(4242));
        assert_eq!(parse_active_lock_pid("boot_id=b1\npid=0\n"), None);
        assert_eq!(parse_active_lock_pid("boot_id=b1\n"), None);

        // `kill(pid, 0) == 0` and `EPERM (1)` both mean ALIVE; `ESRCH (3)` means DEAD.
        assert!(unix_kill_zero_indicates_alive(0, None));
        assert!(unix_kill_zero_indicates_alive(-1, Some(1))); // EPERM
        assert!(!unix_kill_zero_indicates_alive(-1, Some(3))); // ESRCH

        let tmp = tempdir().unwrap();

        // 1. Live PID (current process) MUST NOT be swept even with Duration::ZERO!
        let live_dir = tmp.path().join("proc_live_pid");
        fs::create_dir_all(&live_dir).unwrap();
        let live_active = live_dir.join(ACTIVE_SPILL_LOCK_FILENAME);
        fs::write(
            &live_active,
            format!("boot_id=b1\npid={}\n", std::process::id()),
        )
        .unwrap();
        let mut live_file = open_active_lock_file_nofollow(&live_active).unwrap();
        let mut rep_live = SpillSweepReport::default();
        inspect_flock_unsupported_active_dir(
            &live_dir,
            &mut live_file,
            Duration::ZERO,
            &mut rep_live,
        );
        assert_eq!(rep_live.skipped_active_lock, 1);
        assert_eq!(rep_live.removed_dirs, 0);
        assert!(live_dir.is_dir());

        // 2. Confirmed-dead PID (spawned and reaped child) is spared within stale_grace and
        //    reclaimed once stale_grace elapses.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn short-lived child");
        let dead_pid = child.id();
        let _ = child.wait();

        let dead_dir = tmp.path().join("proc_dead_pid");
        fs::create_dir_all(&dead_dir).unwrap();
        fs::write(dead_dir.join("nano_scoped_seg_dead.seg"), vec![0x44; 512]).unwrap();
        let dead_active = dead_dir.join(ACTIVE_SPILL_LOCK_FILENAME);
        fs::write(&dead_active, format!("boot_id=b2\npid={dead_pid}\n")).unwrap();

        let mut dead_file = open_active_lock_file_nofollow(&dead_active).unwrap();
        let mut rep_fresh = SpillSweepReport::default();
        inspect_flock_unsupported_active_dir(
            &dead_dir,
            &mut dead_file,
            Duration::from_secs(3600),
            &mut rep_fresh,
        );
        assert_eq!(rep_fresh.skipped_fresh_unlocked, 1);
        assert_eq!(rep_fresh.removed_dirs, 0);
        assert!(dead_dir.is_dir());

        let mut rep_stale = SpillSweepReport::default();
        inspect_flock_unsupported_active_dir(
            &dead_dir,
            &mut dead_file,
            Duration::ZERO,
            &mut rep_stale,
        );
        assert_eq!(rep_stale.removed_dirs, 1);
        assert!(rep_stale.reclaimed_bytes >= 512);
        assert!(!dead_dir.exists());
    }
}

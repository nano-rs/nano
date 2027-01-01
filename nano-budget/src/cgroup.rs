// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hierarchical Linux cgroup v2/v1 and host physical memory/CPU probes.
//!
//! Walks `/proc/self/cgroup` from leaf scope/container through every ancestor slice up to the
//! cgroup root so Kubernetes pods, Docker `--cgroupns=host` containers, systemd slices, and
//! bare-metal Linux/macOS/BSD hosts all observe their real effective limits.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::parse::{
    parse_cgroup_memory_limit, parse_cgroup_v1_cpu_quota, parse_cgroup_v2_cpu_max,
    parse_cpuset_cpu_count, parse_proc_meminfo_total_bytes, parse_proc_status_vm_rss_bytes,
};
use crate::BudgetSource;

/// Build ordered candidate paths along `/proc/self/cgroup` (leaf -> ancestor -> root) for a
/// given cgroup v2 filename and cgroup v1 controller/filename pair.
pub fn cgroup_controller_candidate_paths(
    proc_self_cgroup: &str,
    v2_file: &str,
    v1_controller: &str,
    v1_mount: &str,
    v1_file: &str,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    let mut push_hierarchy = |base: &str, rel: &str, file: &str| {
        let trimmed = rel.trim().trim_start_matches('/');
        if !trimmed.is_empty() && !trimmed.contains("..") {
            let mut cur = PathBuf::from(base).join(trimmed);
            let base_path = Path::new(base);
            while cur != base_path {
                push_unique(cur.join(file));
                if !cur.pop() {
                    break;
                }
            }
        }
        push_unique(Path::new(base).join(file));
    };

    for line in proc_self_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hier_id), Some(controllers), Some(rel_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hier_id == "0" && controllers.is_empty() {
            push_hierarchy("/sys/fs/cgroup", rel_path, v2_file);
        } else if controllers.split(',').any(|c| c == v1_controller) {
            push_hierarchy(v1_mount, rel_path, v1_file);
        }
    }

    push_unique(Path::new("/sys/fs/cgroup").join(v2_file));
    push_unique(Path::new(v1_mount).join(v1_file));
    paths
}

/// Build ordered candidate cgroup v2 (`memory.max`) and v1 (`memory.limit_in_bytes`) limit file
/// paths from `/proc/self/cgroup`, walking nested systemd/Kubernetes/Docker `--cgroupns=host`
/// slices up to the cgroup root so host-namespace containers observe their real memory cap.
pub fn cgroup_memory_limit_candidate_paths(proc_self_cgroup: &str) -> Vec<PathBuf> {
    cgroup_controller_candidate_paths(
        proc_self_cgroup,
        "memory.max",
        "memory",
        "/sys/fs/cgroup/memory",
        "memory.limit_in_bytes",
    )
}

/// Build ordered candidate cgroup v2 (`memory.current`) and v1 (`memory.usage_in_bytes`) live
/// usage file paths from `/proc/self/cgroup` (leaf -> ancestor -> root).
pub fn cgroup_memory_usage_candidate_paths(proc_self_cgroup: &str) -> Vec<PathBuf> {
    cgroup_controller_candidate_paths(
        proc_self_cgroup,
        "memory.current",
        "memory",
        "/sys/fs/cgroup/memory",
        "memory.usage_in_bytes",
    )
}

/// Pure testable hierarchical cgroup memory limit reader returning `(bytes, source, path)` for the
/// tightest finite bound across cgroup v2 and v1.
pub(crate) fn read_cgroup_memory_limit_with_reader<F>(
    proc_self_cgroup: &str,
    read_file: F,
) -> Option<(u64, BudgetSource, PathBuf)>
where
    F: Fn(&Path) -> Option<String>,
{
    let mut tightest: Option<(u64, BudgetSource, PathBuf)> = None;
    for path in cgroup_memory_limit_candidate_paths(proc_self_cgroup) {
        let Some(raw) = read_file(&path) else {
            continue;
        };
        let Some(limit) = parse_cgroup_memory_limit(&raw) else {
            continue;
        };
        let source = match path.file_name().and_then(|n| n.to_str()) {
            Some("memory.max") => BudgetSource::CgroupV2,
            _ => BudgetSource::CgroupV1,
        };
        match &tightest {
            Some((cur, _, _)) if limit >= *cur => {}
            _ => tightest = Some((limit, source, path)),
        }
    }
    tightest
}

/// Read the tightest finite container cgroup memory limit in bytes along with whether it came
/// from cgroup v2 (`memory.max`) or cgroup v1 (`memory.limit_in_bytes`).
pub fn read_cgroup_memory_limit_with_source() -> Option<(u64, BudgetSource)> {
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    read_cgroup_memory_limit_with_reader(&proc_cgroup, |p| fs::read_to_string(p).ok())
        .map(|(bytes, source, _)| (bytes, source))
}

/// Read the effective container cgroup memory limit in bytes across Linux cgroup v2 (`memory.max`,
/// including non-root `/proc/self/cgroup` slices and ancestor bounds) and cgroup v1
/// (`memory.limit_in_bytes`). Returns the tightest finite limit, or `None` outside cgroup-capped
/// containers.
pub fn read_cgroup_memory_limit_bytes() -> Option<u64> {
    read_cgroup_memory_limit_with_source().map(|(bytes, _)| bytes)
}

/// Pure testable live memory usage reader for `WorkloadMonitor`:
/// 1. When a tightest finite cgroup limit exists at `limit_path`, reads its sibling
///    `memory.current` (v2) or `memory.usage_in_bytes` (v1) — the exact counter enforced against
///    that limit.
/// 2. Otherwise walks hierarchical cgroup v2 `memory.current` / v1 `memory.usage_in_bytes`
///    (leaf -> ancestor -> root) and returns the first positive reading.
/// 3. Falls back to Linux `/proc/self/status` `VmRSS:`.
pub(crate) fn read_current_memory_usage_with_reader<F>(
    proc_self_cgroup: &str,
    proc_self_status: Option<&str>,
    read_file: F,
) -> Option<u64>
where
    F: Fn(&Path) -> Option<String>,
{
    if let Some((_, source, limit_path)) =
        read_cgroup_memory_limit_with_reader(proc_self_cgroup, &read_file)
    {
        let usage_file = match source {
            BudgetSource::CgroupV2 => "memory.current",
            _ => "memory.usage_in_bytes",
        };
        let usage_path = limit_path.with_file_name(usage_file);
        if let Some(usage) = read_file(&usage_path)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&b| b > 0)
        {
            return Some(usage);
        }
    }

    for path in cgroup_memory_usage_candidate_paths(proc_self_cgroup) {
        if let Some(usage) = read_file(&path)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&b| b > 0)
        {
            return Some(usage);
        }
    }

    proc_self_status.and_then(parse_proc_status_vm_rss_bytes)
}

/// Read current live process/container memory usage in bytes for pressure monitoring
/// (`WorkloadMonitor`).
///
/// Prefers hierarchical cgroup v2 `memory.current` or cgroup v1 `memory.usage_in_bytes`,
/// falling back to Linux `/proc/self/status` `VmRSS:`.
pub fn read_current_memory_usage_bytes() -> Option<u64> {
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let proc_status = fs::read_to_string("/proc/self/status").ok();
    read_current_memory_usage_with_reader(&proc_cgroup, proc_status.as_deref(), |p| {
        fs::read_to_string(p).ok()
    })
}

/// Pure testable hierarchical cgroup CPU limit reader across cgroup v2 `cpu.max`, cgroup v1
/// `cpu.cfs_quota_us` / `cpu.cfs_period_us` (both `cpu` and `cpu,cpuacct` mounts), and
/// `cpuset.cpus.effective` / `cpuset.cpus`.
pub(crate) fn read_cgroup_cpu_limit_with_reader<F>(
    proc_self_cgroup: &str,
    read_file: F,
) -> Option<usize>
where
    F: Fn(&Path) -> Option<String>,
{
    let mut tightest: Option<usize> = None;
    let mut record = |n: usize| {
        tightest = Some(match tightest {
            Some(cur) => cur.min(n),
            None => n,
        });
    };

    for path in cgroup_controller_candidate_paths(
        proc_self_cgroup,
        "cpu.max",
        "cpu",
        "/sys/fs/cgroup/cpu",
        "cpu.cfs_quota_us",
    ) {
        if path.file_name().and_then(|n| n.to_str()) == Some("cpu.max") {
            if let Some(raw) = read_file(&path) {
                if let Some(cpus) = parse_cgroup_v2_cpu_max(&raw) {
                    record(cpus);
                }
            }
        } else if let Some(quota_raw) = read_file(&path) {
            let period_path = path.with_file_name("cpu.cfs_period_us");
            if let Some(period_raw) = read_file(&period_path) {
                if let Some(cpus) = parse_cgroup_v1_cpu_quota(&quota_raw, &period_raw) {
                    record(cpus);
                }
            }
        }
    }

    for path in cgroup_controller_candidate_paths(
        proc_self_cgroup,
        "cpu.max",
        "cpu",
        "/sys/fs/cgroup/cpu,cpuacct",
        "cpu.cfs_quota_us",
    ) {
        if path.file_name().and_then(|n| n.to_str()) == Some("cpu.cfs_quota_us") {
            if let Some(quota_raw) = read_file(&path) {
                let period_path = path.with_file_name("cpu.cfs_period_us");
                if let Some(period_raw) = read_file(&period_path) {
                    if let Some(cpus) = parse_cgroup_v1_cpu_quota(&quota_raw, &period_raw) {
                        record(cpus);
                    }
                }
            }
        }
    }

    for path in cgroup_controller_candidate_paths(
        proc_self_cgroup,
        "cpuset.cpus.effective",
        "cpuset",
        "/sys/fs/cgroup/cpuset",
        "cpuset.cpus",
    ) {
        if let Some(raw) = read_file(&path) {
            if let Some(cpus) = parse_cpuset_cpu_count(&raw) {
                record(cpus);
            }
        }
    }

    tightest
}

/// Read the tightest finite container cgroup CPU limit across cgroup v2 (`cpu.max`,
/// `cpuset.cpus.effective`) and cgroup v1 (`cpu.cfs_quota_us` / `cpu.cfs_period_us`, `cpuset.cpus`).
pub fn read_cgroup_cpu_limit() -> Option<usize> {
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    read_cgroup_cpu_limit_with_reader(&proc_cgroup, |p| fs::read_to_string(p).ok())
}

/// The soft limit on open files of this process (`ulimit -n`); `None` when unlimited or unknown.
pub fn open_file_soft_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` only writes the `rlimit` struct it is given.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
        if rc == 0 && lim.rlim_cur != libc::RLIM_INFINITY {
            return Some(lim.rlim_cur as u64);
        }
    }
    None
}

fn probe_host_physical_memory_bytes() -> Option<u64> {
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        if let Some(bytes) = parse_proc_meminfo_total_bytes(&raw) {
            return Some(bytes);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        // SAFETY: `libc::sysctlbyname` writes at most `size` bytes into `mem` for `"hw.memsize"`.
        let rc = unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&mut mem as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && mem > 0 {
            return Some(mem);
        }
    }
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if out.status.success() {
                if let Ok(s) = std::str::from_utf8(&out.stdout) {
                    if let Ok(bytes) = s.trim().parse::<u64>() {
                        if bytes > 0 {
                            return Some(bytes);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Read physical host RAM in bytes (cached once per process: Linux `/proc/meminfo`, macOS
/// `sysctlbyname("hw.memsize")`, BSD `sysctl -n hw.memsize`). Returns `None` if unavailable.
pub fn read_host_physical_memory_bytes() -> Option<u64> {
    static HOST_PHYSICAL_MEM: OnceLock<Option<u64>> = OnceLock::new();
    *HOST_PHYSICAL_MEM.get_or_init(probe_host_physical_memory_bytes)
}

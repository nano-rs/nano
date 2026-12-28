// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure parsers for human-readable memory strings, Linux `/proc` files, and cgroup v1/v2 control files.

pub const KIB: u64 = 1024;
pub const MIB: u64 = 1024 * KIB;
pub const GIB: u64 = 1024 * MIB;
pub const TIB: u64 = 1024 * GIB;

/// Upper sentinel above which cgroup memory limits are treated as unlimited (`1 PiB`).
///
/// Cgroup v1 reports unlimited as a page-aligned value near `i64::MAX` (e.g. `9223372036854771712`).
/// Any value `>= 1 PiB` is not a real finite container limit.
const CGROUP_UNLIMITED_SENTINEL_BYTES: u64 = 1u64 << 50;

/// Returns `true` if an env var value is empty/whitespace or `"auto"` (ASCII case-insensitive).
pub fn is_auto_or_empty(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto")
}

/// Parse a raw byte integer (e.g. `"67108864"`) or human memory string (e.g. `"48MB"`, `"128MiB"`,
/// `"16GB"`, `"1.5GiB"`) into exact `u64` bytes.
///
/// Returns `None` for empty, `"auto"`, zero, negative, overflowing, or malformed values.
pub fn parse_human_memory_bytes_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if is_auto_or_empty(trimmed) {
        return None;
    }
    if let Ok(exact) = trimmed.parse::<u64>() {
        return (exact > 0).then_some(exact);
    }

    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    let num_str = num_part.trim();
    if num_str.is_empty() {
        return None;
    }

    let unit = unit_part.trim().to_ascii_lowercase();
    let unit_mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "ki" | "kb" | "kib" => KIB,
        "m" | "mi" | "mb" | "mib" => MIB,
        "g" | "gi" | "gb" | "gib" => GIB,
        "t" | "ti" | "tb" | "tib" => TIB,
        _ => return None,
    };

    if let Ok(whole) = num_str.parse::<u64>() {
        if whole == 0 {
            return None;
        }
        return whole.checked_mul(unit_mult);
    }

    let value: f64 = num_str.parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let bytes = value * (unit_mult as f64);
    if !bytes.is_finite() || bytes <= 0.0 || bytes >= (u64::MAX as f64) {
        return None;
    }
    Some((bytes.round() as u64).max(1))
}

/// Parse a raw byte integer or human memory string into exact `usize` bytes.
///
/// Returns `None` for empty, `"auto"`, zero, malformed, or values exceeding `usize::MAX`.
pub fn parse_human_memory_bytes(raw: &str) -> Option<usize> {
    parse_human_memory_bytes_u64(raw).and_then(|b| usize::try_from(b).ok())
}

/// Parse a DuckDB / human memory string (e.g. `"256MB"`, `"1GB"`, `"1.5GiB"`, `"512M"`, or raw bytes)
/// into whole MiB (floored at `1 MiB` when valid and positive).
pub fn parse_human_memory_mib(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if is_auto_or_empty(trimmed) {
        return None;
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    let value: f64 = num_part.trim().parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let unit = unit_part.trim().to_ascii_lowercase();
    let bytes = match unit.as_str() {
        "" | "b" => value,
        "k" | "ki" | "kb" | "kib" => value * (KIB as f64),
        "m" | "mi" | "mb" | "mib" => value * (MIB as f64),
        "g" | "gi" | "gb" | "gib" => value * (GIB as f64),
        "t" | "ti" | "tb" | "tib" => value * (TIB as f64),
        _ => return None,
    };
    if !bytes.is_finite() || bytes <= 0.0 {
        return None;
    }
    let mib = (bytes / (MIB as f64)).round();
    if !mib.is_finite() || mib >= (u64::MAX as f64) {
        return None;
    }
    Some((mib as u64).max(1))
}

fn parse_proc_kv_bytes(rest: &str) -> Option<u64> {
    let mut parts = rest.split_whitespace();
    let val = parts.next()?.parse::<u64>().ok()?;
    let unit = parts.next().unwrap_or("kB");
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "b" | "bytes" => 1,
        "kb" | "kib" => KIB,
        "mb" | "mib" => MIB,
        "gb" | "gib" => GIB,
        _ => KIB,
    };
    Some(val.saturating_mul(mult))
}

/// Parse `MemTotal:` from Linux `/proc/meminfo` into bytes.
pub fn parse_proc_meminfo_total_bytes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let bytes = parse_proc_kv_bytes(rest)?;
            if bytes > 0 {
                return Some(bytes);
            }
        }
    }
    None
}

/// Parse `MemTotal:` and `MemAvailable:` from Linux `/proc/meminfo` into
/// `(mem_total_bytes, mem_available_bytes)`.
pub fn parse_proc_meminfo_bytes(raw: &str) -> Option<(u64, u64)> {
    let mut total: Option<u64> = None;
    let mut available: Option<u64> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_proc_kv_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = parse_proc_kv_bytes(rest);
        }
        if total.is_some() && available.is_some() {
            break;
        }
    }
    let total_bytes = total.filter(|&t| t > 0)?;
    let avail_bytes = available?.min(total_bytes);
    Some((total_bytes, avail_bytes))
}

/// Parse `VmRSS:` (typically in kB) from Linux `/proc/self/status` into bytes.
pub fn parse_proc_status_vm_rss_bytes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return parse_proc_kv_bytes(rest).filter(|&b| b > 0);
        }
    }
    None
}

/// Parse a Linux cgroup v2 (`memory.max`) or v1 (`memory.limit_in_bytes`) memory limit string.
///
/// Returns `None` for `"max"`, empty, `0`, invalid values, or unlimited sentinels (`>= 1 PiB`).
pub fn parse_cgroup_memory_limit(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    if bytes == 0 || bytes >= CGROUP_UNLIMITED_SENTINEL_BYTES {
        return None;
    }
    Some(bytes)
}

/// Parse Linux cgroup v2 `cpu.max` (`"<quota> <period>"`, e.g. `"200000 100000"` -> `Some(2)`).
///
/// Returns `None` for `"max <period>"` or malformed values.
pub fn parse_cgroup_v2_cpu_max(raw: &str) -> Option<usize> {
    let mut parts = raw.split_whitespace();
    let quota_str = parts.next()?;
    let period_str = parts.next()?;
    if quota_str.eq_ignore_ascii_case("max") {
        return None;
    }
    let quota: u64 = quota_str.parse().ok()?;
    let period: u64 = period_str.parse().ok()?;
    if quota == 0 || period == 0 {
        return None;
    }
    let cpus = quota.div_ceil(period).max(1);
    usize::try_from(cpus).ok()
}

/// Parse Linux cgroup v1 `cpu.cfs_quota_us` and `cpu.cfs_period_us`.
pub fn parse_cgroup_v1_cpu_quota(quota_raw: &str, period_raw: &str) -> Option<usize> {
    let quota: i64 = quota_raw.trim().parse().ok()?;
    let period: i64 = period_raw.trim().parse().ok()?;
    if quota <= 0 || period <= 0 {
        return None;
    }
    let cpus = (quota as u64).div_ceil(period as u64).max(1);
    usize::try_from(cpus).ok()
}

/// Parse Linux cpuset list format (e.g. `"0-3"` -> `4`, `"0,2,4-7"` -> `6`) into CPU count.
pub fn parse_cpuset_cpu_count(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut count: usize = 0;
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start: usize = start_s.trim().parse().ok()?;
            let end: usize = end_s.trim().parse().ok()?;
            if end < start || end.saturating_sub(start) > 16_384 {
                return None;
            }
            count = count.saturating_add(end - start + 1);
        } else {
            let _cpu: usize = token.parse().ok()?;
            count = count.saturating_add(1);
        }
    }
    (count > 0).then_some(count)
}

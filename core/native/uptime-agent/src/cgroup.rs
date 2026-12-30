//! Zero-alloc Linux kernel (`/proc`) and cgroup v2 (`/sys/fs/cgroup`) telemetry reader,
//! plus verification of the systemd resource walls between production and test work.
//!
//! Every read resolves under a configurable `sysroot` (default `/`), so 100% of parsing
//! and pressure/OOM transitions run deterministically on both macOS and Linux using
//! synthetic fixture trees.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::packet::Level;
use crate::read_file_into_str;

pub const MAX_SYS_FILE_BYTES: usize = 64 * 1024;

pub const PRODUCTION_SLICE: &str = "production.slice";
pub const PRODUCTION_WORKERS_SLICE: &str = "production-workers.slice";
pub const TEST_SLICE: &str = "testing.slice";
pub const WATCH_SERVICE: &str = "siso-uptime-agent.service";
/// `Environment=` marker that makes a `*worker*` unit a production worker.
pub const PRODUCTION_ENV: &str = "SISO_ENV=production";
pub const MAX_TEST_QUOTA_PCT: f64 = 350.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryVerdict {
    pub ok: bool,
    pub level: Level,
    pub detail: String,
    /// True when the failure must bypass consecutive-failure debounce (e.g. `oom_kill` delta > 0).
    pub immediate: bool,
}

impl TelemetryVerdict {
    pub fn ok(detail: String) -> Self {
        Self { ok: true, level: Level::Ok, detail, immediate: false }
    }

    pub fn fail(level: Level, detail: String, immediate: bool) -> Self {
        Self { ok: false, level, detail, immediate }
    }
}

/// Aggregate `/proc/stat` CPU counters (jiffies).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcStatCpu {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl ProcStatCpu {
    pub fn total(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    pub fn idle_total(self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Returns CPU utilization in basis points (0..=10_000, i.e. 100.00% == 10_000)
    /// between `prev` and `self`, or `None` if counters did not advance.
    pub fn busy_bps_since(self, prev: Self) -> Option<u32> {
        let total_delta = self.total().checked_sub(prev.total())?;
        if total_delta == 0 {
            return None;
        }
        let idle_delta = self.idle_total().saturating_sub(prev.idle_total()).min(total_delta);
        let busy = total_delta - idle_delta;
        Some(((u128::from(busy) * 10_000) / u128::from(total_delta)) as u32)
    }
}

/// Zero-alloc parser for the aggregate `cpu ` line in `/proc/stat`.
pub fn parse_proc_stat(text: &str) -> Option<ProcStatCpu> {
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("cpu")
            && rest.starts_with(char::is_whitespace)
        {
            let mut cols = rest.split_ascii_whitespace();
            let user = parse_u64(cols.next()?)?;
            let nice = parse_u64(cols.next()?)?;
            let system = parse_u64(cols.next()?)?;
            let idle = parse_u64(cols.next()?)?;
            let iowait = cols.next().and_then(parse_u64).unwrap_or(0);
            let irq = cols.next().and_then(parse_u64).unwrap_or(0);
            let softirq = cols.next().and_then(parse_u64).unwrap_or(0);
            let steal = cols.next().and_then(parse_u64).unwrap_or(0);
            return Some(ProcStatCpu { user, nice, system, idle, iowait, irq, softirq, steal });
        }
    }
    None
}

/// Host memory snapshot parsed from `/proc/meminfo`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub mem_total_mib: u64,
    pub avail_mib: u64,
    pub swap_total_mib: u64,
    pub swap_used_mib: u64,
}

impl MemInfo {
    pub fn swap_used_pct(self) -> u64 {
        if self.swap_total_mib == 0 {
            return 0;
        }
        ((u128::from(self.swap_used_mib) * 100 + u128::from(self.swap_total_mib / 2)) / u128::from(self.swap_total_mib)) as u64
    }
}

/// Zero-alloc parser for `/proc/meminfo`. Requires `MemAvailable`, `SwapTotal`, and `SwapFree`.
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let mut mem_total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    let mut swap_total_kib: Option<u64> = None;
    let mut swap_free_kib: Option<u64> = None;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_ascii_whitespace();
        let Some(num_str) = parts.next() else {
            continue;
        };
        let unit = parts.next();
        if unit != Some("kB") {
            continue;
        }
        let Some(val) = parse_u64(num_str) else {
            continue;
        };
        match key {
            "MemTotal" => mem_total_kib = Some(val),
            "MemAvailable" => avail_kib = Some(val),
            "SwapTotal" => swap_total_kib = Some(val),
            "SwapFree" => swap_free_kib = Some(val),
            _ => {}
        }
    }

    let avail = avail_kib?;
    let swap_total = swap_total_kib?;
    let swap_free = swap_free_kib?;
    let swap_used = swap_total.saturating_sub(swap_free);
    Some(MemInfo {
        mem_total_mib: mem_total_kib.unwrap_or(0) / 1024,
        avail_mib: avail / 1024,
        swap_total_mib: swap_total / 1024,
        swap_used_mib: swap_used / 1024,
    })
}

pub fn mem_verdict(text: &str, floor_mib: u64, swap_warn_pct: u64, swap_crit_pct: u64) -> TelemetryVerdict {
    let Some(m) = parse_meminfo(text) else {
        return TelemetryVerdict::fail(Level::Crit, "meminfo lacks MemAvailable, SwapTotal or SwapFree".to_owned(), false);
    };
    let swap_pct = m.swap_used_pct();
    let what = format!("{} MiB available, swap {}/{} MiB ({swap_pct}%)", m.avail_mib, m.swap_used_mib, m.swap_total_mib);
    if m.avail_mib < floor_mib {
        return TelemetryVerdict::fail(Level::Crit, format!("{what}: available under the {floor_mib} MiB floor"), false);
    }
    if swap_pct >= swap_crit_pct {
        return TelemetryVerdict::fail(Level::Crit, format!("{what}: swap >= {swap_crit_pct}%"), false);
    }
    if swap_pct >= swap_warn_pct {
        return TelemetryVerdict::fail(Level::Warn, format!("{what}: swap >= {swap_warn_pct}% warn"), false);
    }
    TelemetryVerdict::ok(what)
}

/// Snapshot parsed from `/proc/loadavg` (fixed-point hundredths to stay exact and zero-alloc).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadAvg {
    pub load1_x100: u32,
    pub load5_x100: u32,
    pub load15_x100: u32,
    pub runnable: u32,
    pub total_tasks: u32,
}

pub fn parse_loadavg(text: &str) -> Option<LoadAvg> {
    let mut parts = text.split_ascii_whitespace();
    let load1_x100 = parse_fixed_x100(parts.next()?)?;
    let load5_x100 = parse_fixed_x100(parts.next()?)?;
    let load15_x100 = parse_fixed_x100(parts.next()?)?;
    let (runnable_s, total_s) = parts.next()?.split_once('/')?;
    let runnable = parse_u64(runnable_s)? as u32;
    let total_tasks = parse_u64(total_s)? as u32;
    Some(LoadAvg { load1_x100, load5_x100, load15_x100, runnable, total_tasks })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLimit {
    Max,
    Bytes(u64),
}

pub fn parse_memory_limit(text: &str) -> Option<MemoryLimit> {
    let trimmed = text.trim();
    if trimmed == "max" {
        return Some(MemoryLimit::Max);
    }
    parse_u64(trimmed).map(MemoryLimit::Bytes)
}

pub fn parse_memory_current(text: &str) -> Option<u64> {
    parse_u64(text.trim())
}

/// Counters from cgroup v2 `memory.events`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: Option<u64>,
    pub oom_group_kill: Option<u64>,
}

pub fn parse_memory_events(text: &str) -> Option<MemoryEvents> {
    let mut ev = MemoryEvents::default();
    let mut seen_any = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let key = parts.next()?;
        let val = parse_u64(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        if !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return None;
        }
        seen_any = true;
        match key {
            "low" => ev.low = val,
            "high" => ev.high = val,
            "max" => ev.max = val,
            "oom" => ev.oom = val,
            "oom_kill" => ev.oom_kill = Some(val),
            "oom_group_kill" => ev.oom_group_kill = Some(val),
            _ => {}
        }
    }
    if seen_any { Some(ev) } else { None }
}

/// First read takes a baseline (old kills are history).
/// Any `oom_kill` or `oom` delta > 0 returns `Crit` with `immediate = true` (no debounce!).
pub fn oom_verdict(events: Option<MemoryEvents>, prev: Option<MemoryEvents>) -> TelemetryVerdict {
    let Some(now) = events else {
        return TelemetryVerdict::fail(Level::Crit, "memory.events missing or unreadable: cgroup gone or corrupt".to_owned(), false);
    };
    let Some(now_kills) = now.oom_kill else {
        return TelemetryVerdict::fail(Level::Crit, "memory.events has no oom_kill counter".to_owned(), false);
    };
    let Some(prev) = prev else {
        return TelemetryVerdict::ok("baseline taken".to_owned());
    };
    let prev_kills = prev.oom_kill.unwrap_or(0);
    let kill_delta = now_kills.saturating_sub(prev_kills);
    let oom_delta = now.oom.saturating_sub(prev.oom);
    let high_delta = now.high.saturating_sub(prev.high);
    if kill_delta > 0 || oom_delta > 0 {
        return TelemetryVerdict::fail(Level::Crit, format!("{kill_delta} OOM kill(s), {oom_delta} OOM event(s) since the last round"), true);
    }
    if high_delta > 0 {
        return TelemetryVerdict::fail(Level::Warn, format!("memory.high hit {high_delta} time(s) since the last round: reclaim pressure"), false);
    }
    TelemetryVerdict::ok("no OOM or memory.high hits".to_owned())
}

/// Counters from cgroup v2 `cpu.stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

pub fn parse_cpu_stat(text: &str) -> Option<CpuStat> {
    let mut stat = CpuStat::default();
    let mut seen_usage = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let key = parts.next()?;
        let val = parse_u64(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        match key {
            "usage_usec" => {
                stat.usage_usec = val;
                seen_usage = true;
            }
            "user_usec" => stat.user_usec = val,
            "system_usec" => stat.system_usec = val,
            "nr_periods" => stat.nr_periods = val,
            "nr_throttled" => stat.nr_throttled = val,
            "throttled_usec" => stat.throttled_usec = val,
            _ => {}
        }
    }
    if seen_usage { Some(stat) } else { None }
}

/// One PSI pressure line (`some` or `full`) with averages stored as hundredths (e.g. `12.34` -> `1234`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PsiLine {
    pub avg10_x100: u32,
    pub avg60_x100: u32,
    pub avg300_x100: u32,
    pub total_usec: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PsiPressure {
    pub some: Option<PsiLine>,
    pub full: Option<PsiLine>,
}

/// Zero-alloc parser for cgroup v2 `cpu.pressure` or `memory.pressure`.
/// Fails closed (returns `None`) if a present line is corrupt or truncated.
pub fn parse_psi(text: &str) -> Option<PsiPressure> {
    let mut psi = PsiPressure::default();
    let mut seen_any = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let kind = parts.next()?;
        let mut avg10 = None;
        let mut avg60 = None;
        let mut avg300 = None;
        let mut total = None;
        for field in parts {
            let (k, v) = field.split_once('=')?;
            match k {
                "avg10" => avg10 = Some(parse_fixed_x100(v)?),
                "avg60" => avg60 = Some(parse_fixed_x100(v)?),
                "avg300" => avg300 = Some(parse_fixed_x100(v)?),
                "total" => total = Some(parse_u64(v)?),
                _ => return None,
            }
        }
        let parsed = PsiLine { avg10_x100: avg10?, avg60_x100: avg60?, avg300_x100: avg300?, total_usec: total? };
        seen_any = true;
        match kind {
            "some" => psi.some = Some(parsed),
            "full" => psi.full = Some(parsed),
            _ => return None,
        }
    }
    if seen_any { Some(psi) } else { None }
}

/// Combined cgroup v2 slice telemetry snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SliceTelemetry {
    pub memory_current: Option<u64>,
    pub memory_max: Option<MemoryLimit>,
    pub memory_high: Option<MemoryLimit>,
    pub memory_events: Option<MemoryEvents>,
    pub cpu_stat: Option<CpuStat>,
    pub cpu_pressure: Option<PsiPressure>,
    pub memory_pressure: Option<PsiPressure>,
}

/// Reads `/proc/stat` under `sysroot` using caller's reusable buffer.
pub fn read_proc_stat(sysroot: &Path, buf: &mut Vec<u8>) -> Option<ProcStatCpu> {
    let text = read_file_into_str(&sysroot.join("proc/stat"), buf, MAX_SYS_FILE_BYTES).ok()?;
    parse_proc_stat(text)
}

/// Reads `/proc/meminfo` under `sysroot` using caller's reusable buffer.
pub fn read_proc_meminfo(sysroot: &Path, buf: &mut Vec<u8>) -> Result<String, String> {
    let path = sysroot.join("proc/meminfo");
    read_file_into_str(&path, buf, MAX_SYS_FILE_BYTES).map(str::to_owned).map_err(|e| format!("{} unreadable: {e}", path.display()))
}

/// Reads `/proc/loadavg` under `sysroot` using caller's reusable buffer.
pub fn read_proc_loadavg(sysroot: &Path, buf: &mut Vec<u8>) -> Option<LoadAvg> {
    let text = read_file_into_str(&sysroot.join("proc/loadavg"), buf, MAX_SYS_FILE_BYTES).ok()?;
    parse_loadavg(text)
}

/// Resolves `<sysroot>/sys/fs/cgroup/<slice>` while rejecting path traversal (`..`).
pub fn slice_dir(sysroot: &Path, slice: &str) -> Option<PathBuf> {
    let trimmed = slice.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    for comp in trimmed.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return None;
        }
    }
    Some(sysroot.join("sys/fs/cgroup").join(trimmed))
}

/// Reads all supported cgroup v2 controller files for a slice without panicking on missing files.
pub fn read_slice_telemetry(sysroot: &Path, slice: &str, buf: &mut Vec<u8>) -> Option<SliceTelemetry> {
    let dir = slice_dir(sysroot, slice)?;
    if !dir.is_dir() {
        return None;
    }
    let memory_current = read_file_into_str(&dir.join("memory.current"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_current);
    let memory_max = read_file_into_str(&dir.join("memory.max"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_limit);
    let memory_high = read_file_into_str(&dir.join("memory.high"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_limit);
    let memory_events = read_file_into_str(&dir.join("memory.events"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_events);
    let cpu_stat = read_file_into_str(&dir.join("cpu.stat"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_cpu_stat);
    let cpu_pressure = read_file_into_str(&dir.join("cpu.pressure"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_psi);
    let memory_pressure = read_file_into_str(&dir.join("memory.pressure"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_psi);
    Some(SliceTelemetry { memory_current, memory_max, memory_high, memory_events, cpu_stat, cpu_pressure, memory_pressure })
}

pub fn cgroup_memory_verdict(
    slice: &str,
    current: Option<u64>,
    max: Option<MemoryLimit>,
    high: Option<MemoryLimit>,
    warn_pct: u64,
    crit_pct: u64,
) -> TelemetryVerdict {
    let Some(cur) = current else {
        return TelemetryVerdict::fail(Level::Crit, format!("{slice}: memory.current missing or corrupt"), false);
    };
    let cur_mib = cur / (1024 * 1024);
    let limit = match max {
        Some(MemoryLimit::Bytes(b)) if b > 0 => b,
        Some(MemoryLimit::Max) | None => {
            if let Some(MemoryLimit::Bytes(h)) = high
                && h > 0
            {
                let pct = ((u128::from(cur) * 100) / u128::from(h)) as u64;
                if pct >= 100 {
                    return TelemetryVerdict::fail(Level::Warn, format!("{slice}: {cur_mib} MiB >= memory.high ({} MiB)", h / (1024 * 1024)), false);
                }
            }
            return TelemetryVerdict::ok(format!("{slice}: {cur_mib} MiB (memory.max unbounded)"));
        }
        Some(MemoryLimit::Bytes(_)) => {
            return TelemetryVerdict::fail(Level::Crit, format!("{slice}: memory.max is 0"), false);
        }
    };
    let pct = ((u128::from(cur) * 100) / u128::from(limit)) as u64;
    let max_mib = limit / (1024 * 1024);
    let msg = format!("{slice}: {cur_mib}/{max_mib} MiB ({pct}%)");
    if pct >= crit_pct {
        return TelemetryVerdict::fail(Level::Crit, format!("{msg} >= {crit_pct}%"), false);
    }
    if pct >= warn_pct {
        return TelemetryVerdict::fail(Level::Warn, format!("{msg} >= {warn_pct}% warn"), false);
    }
    TelemetryVerdict::ok(msg)
}

pub fn psi_verdict(slice: &str, label: &str, psi: Option<PsiPressure>, warn_pct: f64, crit_pct: f64) -> TelemetryVerdict {
    let Some(p) = psi else {
        return TelemetryVerdict::fail(Level::Crit, format!("{slice}: {label} missing or corrupt"), false);
    };
    let Some(line) = p.full.or(p.some) else {
        return TelemetryVerdict::fail(Level::Crit, format!("{slice}: {label} has no some/full line"), false);
    };
    let warn_x100 = (warn_pct * 100.0).round() as u32;
    let crit_x100 = (crit_pct * 100.0).round() as u32;
    let kind_name = if p.full.is_some() { "full" } else { "some" };
    let msg = format!(
        "{slice}: {label} {kind_name} avg10={}.{:02}% avg60={}.{:02}%",
        line.avg10_x100 / 100,
        line.avg10_x100 % 100,
        line.avg60_x100 / 100,
        line.avg60_x100 % 100
    );
    if line.avg10_x100 >= crit_x100 {
        TelemetryVerdict::fail(Level::Crit, format!("{msg} >= {crit_pct:.1}%"), false)
    } else if line.avg10_x100 >= warn_x100 {
        TelemetryVerdict::fail(Level::Warn, format!("{msg} >= {warn_pct:.1}% warn"), false)
    } else {
        TelemetryVerdict::ok(msg)
    }
}

pub fn cpu_throttle_verdict(slice: &str, now: Option<CpuStat>, prev: Option<CpuStat>, warn_pct: u64, crit_pct: u64) -> TelemetryVerdict {
    let Some(cur) = now else {
        return TelemetryVerdict::fail(Level::Crit, format!("{slice}: cpu.stat missing or corrupt"), false);
    };
    let Some(p) = prev else {
        return TelemetryVerdict::ok(format!("{slice}: cpu.stat baseline taken"));
    };
    let periods = cur.nr_periods.saturating_sub(p.nr_periods);
    let throttled = cur.nr_throttled.saturating_sub(p.nr_throttled);
    if periods == 0 {
        return TelemetryVerdict::ok(format!("{slice}: cpu usage delta {} usec", cur.usage_usec.saturating_sub(p.usage_usec)));
    }
    let pct = ((u128::from(throttled) * 100) / u128::from(periods)) as u64;
    let msg = format!("{slice}: throttled {throttled}/{periods} periods ({pct}%)");
    if pct >= crit_pct {
        TelemetryVerdict::fail(Level::Crit, format!("{msg} >= {crit_pct}%"), false)
    } else if pct >= warn_pct {
        TelemetryVerdict::fail(Level::Warn, format!("{msg} >= {warn_pct}% warn"), false)
    } else {
        TelemetryVerdict::ok(msg)
    }
}

/// Formats a compact single-line telemetry summary into `out` without extra allocations.
pub fn write_loadavg_summary(out: &mut String, l: LoadAvg) {
    let _ = write!(
        out,
        "load1={}.{:02} load5={}.{:02} load15={}.{:02} tasks={}/{}",
        l.load1_x100 / 100,
        l.load1_x100 % 100,
        l.load5_x100 / 100,
        l.load5_x100 % 100,
        l.load15_x100 / 100,
        l.load15_x100 % 100,
        l.runnable,
        l.total_tasks
    );
}

/// Verifies that installed systemd units keep test work from starving production.
pub fn verify_unit_dir(dir: &Path) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{} missing: {e}", dir.display()))?;
    let mut files = BTreeMap::new();
    let mut buf = Vec::with_capacity(4096);
    for entry in entries {
        let entry = entry.map_err(|e| format!("readdir {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".service") && !name.ends_with(".slice") {
            continue;
        }
        let path = entry.path();
        if !path.metadata().map(|m| m.is_file()).unwrap_or(false) {
            continue;
        }
        if let Ok(text) = read_file_into_str(&path, &mut buf, MAX_SYS_FILE_BYTES) {
            files.insert(name, text.to_owned());
        }
    }
    Ok(verify_unit_files(&files))
}

pub fn verify_unit_files(files: &BTreeMap<String, String>) -> Vec<String> {
    let mut problems = Vec::new();
    let read_props = |name: &str, probs: &mut Vec<String>| -> BTreeMap<String, String> {
        let Some(text) = files.get(name) else {
            probs.push(format!("{name} missing"));
            return BTreeMap::new();
        };
        parse_unit_props(text)
    };
    let test = read_props(TEST_SLICE, &mut problems);
    let watch = read_props(WATCH_SERVICE, &mut problems);
    let workers = read_props(PRODUCTION_WORKERS_SLICE, &mut problems);
    let production = read_props(PRODUCTION_SLICE, &mut problems);

    let quota = test.get("CPUQuota").or_else(|| test.get("CPUQuotaPerSecUSec")).and_then(|v| parse_quota_pct(v));
    match quota {
        None => problems.push(format!("{TEST_SLICE} has no CPUQuota: test work can take every core")),
        Some(q) if q > MAX_TEST_QUOTA_PCT => problems.push(format!("{TEST_SLICE} CPUQuota {q}% is over {MAX_TEST_QUOTA_PCT}%")),
        Some(_) => {}
    }

    let nice = watch.get("Nice").and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
    if nice > -5 {
        problems.push(format!("{WATCH_SERVICE} Nice must be <= -5 (is {})", watch.get("Nice").map(String::as_str).unwrap_or("unset")));
    }
    let watch_w = watch.get("CPUWeight").and_then(|v| v.parse::<u64>().ok()).unwrap_or(100);
    if watch_w < 500 {
        problems.push(format!("{WATCH_SERVICE} CPUWeight must be >= 500 (is {})", watch.get("CPUWeight").map(String::as_str).unwrap_or("unset")));
    }
    let to_raw = watch.get("TimeoutStartSec").or_else(|| watch.get("TimeoutStartUSec"));
    match to_raw.and_then(|v| parse_systemd_seconds(v)) {
        Some(sec) if sec <= 120.0 => {}
        _ => problems.push(format!("{WATCH_SERVICE} needs a TimeoutStartSec <= 120 (is {})", to_raw.map(String::as_str).unwrap_or("unset"))),
    }
    let production_w = production.get("CPUWeight").and_then(|v| v.parse::<u64>().ok()).unwrap_or(100);
    if production_w < 1000 {
        problems.push(format!("{PRODUCTION_SLICE} CPUWeight must be 1000"));
    }
    if !workers.is_empty() && workers.get("CPUWeight").and_then(|v| v.parse::<u64>().ok()).unwrap_or(100) < 500 {
        problems.push(format!("{PRODUCTION_WORKERS_SLICE} CPUWeight must be >= 500"));
    }
    for (name, text) in files {
        let p = parse_unit_props(text);
        let is_production_worker =
            name.contains("worker") && (p.get("Environment").is_some_and(|e| e.contains(PRODUCTION_ENV)) || name.starts_with("production"));
        if !is_production_worker {
            continue;
        }
        let slice = if name.ends_with(".slice") { name.as_str() } else { p.get("Slice").map(String::as_str).unwrap_or("system.slice") };
        if slice == TEST_SLICE || slice.starts_with("testing-") {
            problems.push(format!("{name}: a production worker in {slice}, inside the test ceiling"));
        } else if !name.ends_with(".slice") && slice != PRODUCTION_WORKERS_SLICE {
            problems.push(format!("{name}: a production worker must run in {PRODUCTION_WORKERS_SLICE}, not {slice}"));
        }
    }
    problems
}

fn parse_unit_props(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphabetic()) {
                out.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    out
}

fn parse_quota_pct(v: &str) -> Option<f64> {
    let t = v.trim();
    if let Some(num_s) = t.strip_suffix('%') {
        return num_s.parse::<f64>().ok().filter(|n| n.is_finite());
    }
    parse_systemd_seconds(t).map(|s| (s * 100.0).round())
}

fn parse_systemd_seconds(v: &str) -> Option<f64> {
    let t = v.trim();
    if t.is_empty() || t == "infinity" {
        return None;
    }
    let mut total = 0.0f64;
    let mut seen = false;
    for tok in t.split_ascii_whitespace() {
        let split = tok.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(tok.len());
        let (num_s, unit) = tok.split_at(split);
        let n = num_s.parse::<f64>().ok().filter(|x| x.is_finite())?;
        let mult = match unit {
            "" | "s" => 1.0,
            "ms" => 1e-3,
            "us" => 1e-6,
            "min" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += n * mult;
        seen = true;
    }
    if seen { Some(total) } else { None }
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parses a non-negative decimal with up to 2 fractional digits into integer hundredths.
fn parse_fixed_x100(s: &str) -> Option<u32> {
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    let whole = parse_u64(whole_s)?;
    let mut frac_val: u64 = 0;
    let fb = frac_s.as_bytes();
    if fb.len() > 4 || !fb.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if let Some(&d1) = fb.first() {
        frac_val += u64::from(d1 - b'0') * 10;
    }
    if let Some(&d2) = fb.get(1) {
        frac_val += u64::from(d2 - b'0');
    }
    let combined = whole.checked_mul(100)?.checked_add(frac_val)?;
    u32::try_from(combined).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_meminfo_and_loadavg() {
        let stat = "cpu  100 10 20 800 50 5 5 10\ncpu0 50 5 10 400 25 2 3 5\n";
        let s1 = parse_proc_stat(stat);
        assert_eq!(s1.map(ProcStatCpu::total), Some(1000));
        let s2 = ProcStatCpu { user: 150, idle: 850, ..ProcStatCpu::default() };
        let base = ProcStatCpu { user: 100, idle: 800, ..ProcStatCpu::default() };
        assert_eq!(s2.busy_bps_since(base), Some(5000));

        let mem = "MemTotal:       16384000 kB\nMemAvailable:    4096000 kB\nSwapTotal:       2097152 kB\nSwapFree:        1048576 kB\n";
        let v = mem_verdict(mem, 512, 50, 80);
        assert!(!v.ok);
        assert_eq!(v.level, Level::Warn);

        let load = parse_loadavg("1.25 0.80 0.55 3/412 9981\n");
        assert_eq!(load.map(|l| (l.load1_x100, l.runnable, l.total_tasks)), Some((125, 3, 412)));
    }

    #[test]
    fn parses_cgroup_v2_limits_oom_deltas_and_psi() {
        assert_eq!(parse_memory_limit("max\n"), Some(MemoryLimit::Max));
        assert_eq!(parse_memory_limit("8589934592\n"), Some(MemoryLimit::Bytes(8_589_934_592)));
        assert_eq!(parse_memory_limit("bad"), None);

        let base = parse_memory_events("low 0\nhigh 2\nmax 0\noom 1\noom_kill 1\n");
        assert!(oom_verdict(base, None).ok);

        let high = parse_memory_events("low 0\nhigh 5\nmax 0\noom 1\noom_kill 1\n");
        let hv = oom_verdict(high, base);
        assert!(!hv.ok);
        assert_eq!(hv.level, Level::Warn);
        assert!(!hv.immediate);

        let killed = parse_memory_events("low 0\nhigh 5\nmax 1\noom 2\noom_kill 2\n");
        let kv = oom_verdict(killed, high);
        assert!(!kv.ok);
        assert_eq!(kv.level, Level::Crit);
        assert!(kv.immediate);

        // Missing oom_kill counter fails closed.
        let missing_kill = parse_memory_events("low 0\nhigh 0\n");
        assert!(!oom_verdict(missing_kill, base).ok);

        // Corrupt PSI fails closed.
        let psi = parse_psi("some avg10=12.50 avg60=4.00 avg300=1.25 total=999\nfull avg10=2.75 avg60=0.50 avg300=0.10 total=42\n");
        assert!(psi.is_some());
        let pv = psi_verdict("production.slice", "memory.pressure", psi, 2.0, 10.0);
        assert!(!pv.ok);
        assert_eq!(pv.level, Level::Warn);
        assert_eq!(parse_psi("some avg10=corrupt total=1\n"), None);
        assert_eq!(parse_psi(""), None);
    }

    #[test]
    fn rejects_path_traversal_in_slice() {
        assert!(slice_dir(Path::new("/"), "../etc").is_none());
        assert!(slice_dir(Path::new("/"), "production.slice/../../etc").is_none());
        assert!(slice_dir(Path::new("/sysroot"), "production.slice").is_some());
    }

    #[test]
    fn verifies_unit_walls() {
        let mut files = BTreeMap::new();
        files.insert(TEST_SLICE.to_owned(), "[Slice]\nCPUQuota=350%\n".to_owned());
        files.insert(WATCH_SERVICE.to_owned(), "[Service]\nNice=-5\nCPUWeight=500\nTimeoutStartSec=120\n".to_owned());
        files.insert(PRODUCTION_SLICE.to_owned(), "[Slice]\nCPUWeight=1000\n".to_owned());
        files.insert(PRODUCTION_WORKERS_SLICE.to_owned(), "[Slice]\nCPUWeight=500\n".to_owned());
        assert!(verify_unit_files(&files).is_empty());

        files.insert("report-worker.service".to_owned(), "[Service]\nSlice=testing-worker.slice\nEnvironment=SISO_ENV=production\n".to_owned());
        let probs = verify_unit_files(&files);
        assert_eq!(probs.len(), 1);
    }
}

//! Steady-state watchdog engine with bounded `O(1)` memory and reusable scratch buffers.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cgroup::{
    self, CpuStat, MAX_SYS_FILE_BYTES, MemoryEvents, ProcStatCpu, cgroup_memory_verdict, cpu_throttle_verdict, mem_verdict, oom_verdict, parse_cpu_stat,
    parse_loadavg, parse_memory_current, parse_memory_events, parse_memory_limit, parse_psi, psi_verdict, read_proc_stat, slice_dir, verify_unit_dir,
    write_loadavg_summary,
};
use crate::config::{PartConfig, PartKind, PressureResource, WatchdogConfig};
use crate::json::write_json_string;
use crate::packet::{Impact, IncidentPacket, Level, PacketInput, build_packet, source_of, why_of};
use crate::probe::{probe_http, probe_stamp, probe_unix_socket};
use crate::state::{DeadmanTracker, Observation, PartState, step_part};
use crate::{RingBuf, fnv1a, read_file_into_str, write_iso8601_ms};

pub const STATUS_SCHEMA: &str = "siso-machine.watchdog-status/1";
pub const TICK_HISTORY_CAP: usize = 64;
pub const SENT_HASH_CAP: usize = 200;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickRecord {
    pub at_ms: u64,
    pub up: u32,
    pub total: u32,
    pub packets: u32,
    pub severity: u8,
}

#[derive(Debug, Clone)]
struct PartSlot {
    cfg: PartConfig,
    state: PartState,
    prev_oom: Option<MemoryEvents>,
    prev_cpu_stat: Option<CpuStat>,
    prev_host_cpu: Option<ProcStatCpu>,
    deadman: DeadmanTracker,
    last_packet: Option<IncidentPacket>,
}

#[derive(Debug, Clone)]
pub struct TickReport {
    pub at_ms: u64,
    pub overall_red: bool,
    pub severity: Level,
    pub up: usize,
    pub total: usize,
    pub emitted_packets: Vec<IncidentPacket>,
}

pub struct WatchdogEngine {
    cfg: WatchdogConfig,
    sysroot: PathBuf,
    slots: Vec<PartSlot>,
    file_buf: Vec<u8>,
    json_buf: String,
    summary_buf: String,
    emitted: Vec<IncidentPacket>,
    sent_hashes: RingBuf<u32, SENT_HASH_CAP>,
    history: RingBuf<TickRecord, TICK_HISTORY_CAP>,
    pub tick_count: u64,
}

impl WatchdogEngine {
    pub fn new(cfg: WatchdogConfig, sysroot: PathBuf, initial_ms: u64) -> Self {
        let mut slots = Vec::with_capacity(cfg.parts.len());
        for p in &cfg.parts {
            slots.push(PartSlot {
                deadman: DeadmanTracker::new(initial_ms, p.max_age_ms),
                state: PartState::new(initial_ms),
                prev_oom: None,
                prev_cpu_stat: None,
                prev_host_cpu: None,
                last_packet: None,
                cfg: p.clone(),
            });
        }
        let part_cap = slots.len();
        Self {
            cfg,
            sysroot,
            slots,
            file_buf: Vec::with_capacity(4096),
            json_buf: String::with_capacity(4096),
            summary_buf: String::with_capacity(512),
            emitted: Vec::with_capacity(part_cap),
            sent_hashes: RingBuf::empty(),
            history: RingBuf::empty(),
            tick_count: 0,
        }
    }

    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    pub fn sent_hashes_len(&self) -> usize {
        self.sent_hashes.len()
    }

    pub fn file_buf_capacity(&self) -> usize {
        self.file_buf.capacity()
    }

    pub fn json_buf_capacity(&self) -> usize {
        self.json_buf.capacity()
    }

    /// Feeds a deadman heartbeat into the named part (or all deadman parts if `part_id` is None).
    pub fn record_deadman_beat(&mut self, part_id: Option<&str>, now_ms: u64) {
        for slot in &mut self.slots {
            if slot.cfg.kind == PartKind::Deadman && part_id.is_none_or(|id| id == slot.cfg.id) {
                slot.deadman.record_beat(now_ms);
            }
        }
    }

    /// Runs one complete sweep over every configured part without allocating unbounded history.
    pub fn tick(&mut self, now_ms: u64) -> TickReport {
        self.emitted.clear();
        let mut degraded_count: u64 = 0;

        for idx in 0..self.slots.len() {
            let outcome = eval_part(&mut self.slots[idx], &self.sysroot, &self.cfg.allow_hosts, &self.cfg.deny_hosts, &mut self.file_buf, now_ms);
            let slot = &mut self.slots[idx];
            let quiet = self.cfg.quiet.contains(&slot.cfg.id);
            let obs = Observation { ok: outcome.0, level: outcome.1, detail: &outcome.2, immediate: outcome.3 };
            let transition = step_part(self.cfg.policy, &mut slot.state, &slot.cfg.id, obs, quiet, now_ms);
            if !slot.state.up {
                degraded_count = degraded_count.saturating_add(1);
            } else {
                slot.last_packet = None;
            }

            if let Some(tr) = transition {
                let key_hash = fnv1a(&tr.key);
                let already_sent = self.sent_hashes.iter().any(|h| h == key_hash);
                if !already_sent {
                    self.sent_hashes.push(key_hash);
                    if tr.event.is_red() {
                        let kind_str = slot.cfg.kind.as_str();
                        let why = why_of(kind_str, &outcome.2, tr.level, tr.event.as_str());
                        let pkt = build_packet(&PacketInput {
                            key: &tr.key,
                            at_ms: now_ms,
                            env: self.cfg.env,
                            source: if slot.cfg.kind == PartKind::Deadman { crate::packet::PacketSource::Deadman } else { source_of(kind_str) },
                            part: &slot.cfg.id,
                            what: &outcome.2,
                            why,
                            level: tr.level,
                            impact: Impact {
                                active_sessions: self.cfg.impact.active_sessions,
                                active_users: self.cfg.impact.active_users,
                                degraded_parts: degraded_count,
                            },
                            release_sha: self.cfg.release_sha.as_deref(),
                            last_good_sha: self.cfg.last_good_sha.as_deref(),
                        });
                        slot.last_packet = Some(pkt.clone());
                        self.emitted.push(pkt);
                    }
                }
            }
        }

        let mut up = 0usize;
        let mut severity = Level::Ok;
        for slot in &self.slots {
            if slot.state.up {
                up += 1;
            } else if level_rank(slot.state.level) > level_rank(severity) {
                severity = slot.state.level;
            }
        }
        let total = self.slots.len();
        let overall_red = up < total;
        if overall_red && severity == Level::Ok {
            severity = Level::Crit;
        }
        self.tick_count = self.tick_count.saturating_add(1);
        self.history.push(TickRecord { at_ms: now_ms, up: up as u32, total: total as u32, packets: self.emitted.len() as u32, severity: level_rank(severity) });

        TickReport { at_ms: now_ms, overall_red, severity, up, total, emitted_packets: self.emitted.clone() }
    }

    /// Formats canonical `siso-machine.watchdog-status/1` JSON into the engine's reusable buffer.
    pub fn render_status_json(&mut self, now_ms: u64) -> &str {
        self.json_buf.clear();
        let mut indices: Vec<usize> = (0..self.slots.len()).collect();
        indices.sort_by(|&a, &b| self.slots[a].cfg.id.cmp(&self.slots[b].cfg.id));

        let mut up = 0usize;
        let mut severity = Level::Ok;
        for &i in &indices {
            if self.slots[i].state.up {
                up += 1;
            } else if level_rank(self.slots[i].state.level) > level_rank(severity) {
                severity = self.slots[i].state.level;
            }
        }
        let total = self.slots.len();
        let red = up < total;
        if red && severity == Level::Ok {
            severity = Level::Crit;
        }

        self.json_buf.push_str("{\"schema\":");
        write_json_string(&mut self.json_buf, STATUS_SCHEMA);
        self.json_buf.push_str(",\"at\":\"");
        write_iso8601_ms(&mut self.json_buf, now_ms);
        self.json_buf.push_str("\",\"overall\":");
        write_json_string(&mut self.json_buf, if red { "red" } else { "green" });
        self.json_buf.push_str(",\"severity\":");
        write_json_string(&mut self.json_buf, severity.as_str());
        let _ = write!(self.json_buf, ",\"up\":{up},\"total\":{total},\"down\":[");

        let mut first_down = true;
        for &i in &indices {
            if !self.slots[i].state.up {
                if !first_down {
                    self.json_buf.push(',');
                }
                first_down = false;
                write_json_string(&mut self.json_buf, &self.slots[i].cfg.id);
            }
        }

        self.json_buf.push_str("],\"parts\":[");
        for (pos, &i) in indices.iter().enumerate() {
            if pos > 0 {
                self.json_buf.push(',');
            }
            let slot = &self.slots[i];
            let lv = if slot.state.up {
                Level::Ok
            } else if slot.state.level == Level::Ok {
                Level::Crit
            } else {
                slot.state.level
            };
            self.json_buf.push_str("{\"id\":");
            write_json_string(&mut self.json_buf, &slot.cfg.id);
            self.json_buf.push_str(",\"kind\":");
            write_json_string(&mut self.json_buf, slot.cfg.kind.as_str());
            self.json_buf.push_str(",\"health\":");
            write_json_string(&mut self.json_buf, slot.state.health.as_str());
            let _ = write!(self.json_buf, ",\"up\":{}", if slot.state.up { "true" } else { "false" });
            self.json_buf.push_str(",\"level\":");
            write_json_string(&mut self.json_buf, lv.as_str());
            self.json_buf.push_str(",\"since\":\"");
            write_iso8601_ms(&mut self.json_buf, slot.state.since_ms);
            self.json_buf.push_str("\",\"detail\":");
            write_json_string(&mut self.json_buf, &slot.state.detail);
            self.json_buf.push('}');
        }

        let _ = write!(self.json_buf, "],\"pages\":{},\"undelivered\":[],\"packets\":[", self.emitted.len());
        let mut first_pkt = true;
        for &i in &indices {
            if !self.slots[i].state.up
                && let Some(pkt) = &self.slots[i].last_packet
            {
                if !first_pkt {
                    self.json_buf.push(',');
                }
                first_pkt = false;
                pkt.write_json(&mut self.json_buf);
            }
        }
        self.json_buf.push_str("]}");
        &self.json_buf
    }

    /// Formats a one-line human summary.
    pub fn render_summary(&mut self) -> &str {
        self.summary_buf.clear();
        let total = self.slots.len();
        let mut down_count = 0usize;
        let mut severity = Level::Ok;
        for slot in &self.slots {
            if !slot.state.up {
                down_count += 1;
                if level_rank(slot.state.level) > level_rank(severity) {
                    severity = slot.state.level;
                }
            }
        }
        if down_count == 0 {
            let _ = write!(self.summary_buf, "watchdog GREEN {total}/{total} up");
            return &self.summary_buf;
        }
        let _ = write!(self.summary_buf, "watchdog RED {} {down_count}/{total} down: ", severity.as_str());
        let mut first = true;
        for slot in &self.slots {
            if !slot.state.up {
                if !first {
                    self.summary_buf.push_str("; ");
                }
                first = false;
                let snippet: String = slot.state.detail.chars().take(90).collect();
                let _ = write!(self.summary_buf, "{} [{}] {snippet}", slot.cfg.id, slot.state.level.as_str());
            }
        }
        &self.summary_buf
    }
}

fn level_rank(l: Level) -> u8 {
    match l {
        Level::Ok => 0,
        Level::Warn => 1,
        Level::Crit => 2,
    }
}

/// Evaluates one configured part, returning `(ok, level, detail, immediate)`.
fn eval_part(
    slot: &mut PartSlot,
    sysroot: &Path,
    allow_hosts: &[String],
    deny_hosts: &[String],
    buf: &mut Vec<u8>,
    now_ms: u64,
) -> (bool, Level, String, bool) {
    let cfg = &slot.cfg;
    let timeout = Duration::from_millis(cfg.timeout_ms);
    match cfg.kind {
        PartKind::Http => {
            let o = probe_http(&cfg.target, cfg.expect, timeout, allow_hosts, deny_hosts);
            (o.ok, o.level, o.detail, o.immediate)
        }
        PartKind::Unix => {
            let o = probe_unix_socket(&cfg.target, timeout);
            (o.ok, o.level, o.detail, o.immediate)
        }
        PartKind::Stamp => {
            let p = if sysroot == Path::new("/") { PathBuf::from(&cfg.target) } else { sysroot.join(cfg.target.trim_start_matches('/')) };
            let o = probe_stamp(&p, now_ms, cfg.max_age_ms);
            (o.ok, o.level, o.detail, o.immediate)
        }
        PartKind::Deadman => {
            if slot.deadman.is_expired(now_ms) {
                let age_s = (slot.deadman.age_ms(now_ms) + 500) / 1000;
                (false, Level::Crit, format!("deadman missed beat: {age_s} s ago (max {} s)", cfg.max_age_ms / 1000), true)
            } else {
                let age_s = (slot.deadman.age_ms(now_ms) + 500) / 1000;
                (true, Level::Ok, format!("beat {age_s} s ago"), false)
            }
        }
        PartKind::HostMemory => {
            let path = sysroot.join("proc/meminfo");
            match read_file_into_str(&path, buf, MAX_SYS_FILE_BYTES) {
                Ok(text) => {
                    let v = mem_verdict(text, cfg.floor_mib, cfg.swap_warn_pct, cfg.swap_crit_pct);
                    (v.ok, v.level, v.detail, v.immediate)
                }
                Err(e) => (false, Level::Crit, format!("meminfo unreadable: {e}"), false),
            }
        }
        PartKind::HostCpu => match read_proc_stat(sysroot, buf) {
            None => (false, Level::Crit, "proc/stat missing or corrupt".to_owned(), false),
            Some(cur) => {
                let prev = slot.prev_host_cpu.replace(cur);
                match prev.and_then(|p| cur.busy_bps_since(p)) {
                    None => (true, Level::Ok, "cpu baseline taken".to_owned(), false),
                    Some(bps) => {
                        let pct = f64::from(bps) / 100.0;
                        let msg = format!("host cpu {pct:.1}%");
                        if pct >= cfg.crit_pct {
                            (false, Level::Crit, format!("{msg} >= {:.1}%", cfg.crit_pct), false)
                        } else if pct >= cfg.warn_pct {
                            (false, Level::Warn, format!("{msg} >= {:.1}% warn", cfg.warn_pct), false)
                        } else {
                            (true, Level::Ok, msg, false)
                        }
                    }
                }
            }
        },
        PartKind::HostLoad => {
            let path = sysroot.join("proc/loadavg");
            match read_file_into_str(&path, buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_loadavg) {
                None => (false, Level::Crit, "proc/loadavg missing or corrupt".to_owned(), false),
                Some(l) => {
                    let mut msg = String::with_capacity(64);
                    write_loadavg_summary(&mut msg, l);
                    let load1 = f64::from(l.load1_x100) / 100.0;
                    if load1 >= cfg.crit_pct {
                        (false, Level::Crit, format!("{msg} >= {:.2}", cfg.crit_pct), false)
                    } else if load1 >= cfg.warn_pct {
                        (false, Level::Warn, format!("{msg} >= {:.2} warn", cfg.warn_pct), false)
                    } else {
                        (true, Level::Ok, msg, false)
                    }
                }
            }
        }
        PartKind::CgroupMemory => {
            let Some(dir) = slice_dir(sysroot, &cfg.target) else {
                return (false, Level::Crit, format!("invalid slice path: {}", cfg.target), false);
            };
            let cur = read_file_into_str(&dir.join("memory.current"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_current);
            let max = read_file_into_str(&dir.join("memory.max"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_limit);
            let high = read_file_into_str(&dir.join("memory.high"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_limit);
            let v = cgroup_memory_verdict(&cfg.target, cur, max, high, cfg.warn_pct as u64, cfg.crit_pct as u64);
            (v.ok, v.level, v.detail, v.immediate)
        }
        PartKind::CgroupOom => {
            let Some(dir) = slice_dir(sysroot, &cfg.target) else {
                return (false, Level::Crit, format!("invalid slice path: {}", cfg.target), false);
            };
            let now_ev = read_file_into_str(&dir.join("memory.events"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_memory_events);
            let prev = slot.prev_oom;
            if now_ev.is_some() {
                slot.prev_oom = now_ev;
            }
            let v = oom_verdict(now_ev, prev);
            (v.ok, v.level, v.detail, v.immediate)
        }
        PartKind::CgroupCpu => {
            let Some(dir) = slice_dir(sysroot, &cfg.target) else {
                return (false, Level::Crit, format!("invalid slice path: {}", cfg.target), false);
            };
            let now_stat = read_file_into_str(&dir.join("cpu.stat"), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_cpu_stat);
            let prev = slot.prev_cpu_stat;
            if now_stat.is_some() {
                slot.prev_cpu_stat = now_stat;
            }
            let v = cpu_throttle_verdict(&cfg.target, now_stat, prev, cfg.warn_pct as u64, cfg.crit_pct as u64);
            (v.ok, v.level, v.detail, v.immediate)
        }
        PartKind::CgroupPsi => {
            let Some(dir) = slice_dir(sysroot, &cfg.target) else {
                return (false, Level::Crit, format!("invalid slice path: {}", cfg.target), false);
            };
            let file_name = match cfg.pressure_resource {
                PressureResource::Memory => "memory.pressure",
                PressureResource::Cpu => "cpu.pressure",
            };
            let psi = read_file_into_str(&dir.join(file_name), buf, MAX_SYS_FILE_BYTES).ok().and_then(parse_psi);
            let v = psi_verdict(&cfg.target, file_name, psi, cfg.warn_pct, cfg.crit_pct);
            (v.ok, v.level, v.detail, v.immediate)
        }
        PartKind::CgroupWalls => {
            let dir = if sysroot == Path::new("/") { PathBuf::from(&cfg.target) } else { sysroot.join(cfg.target.trim_start_matches('/')) };
            match verify_unit_dir(&dir) {
                Ok(probs) if probs.is_empty() => (true, Level::Ok, "cgroup walls hold".to_owned(), false),
                Ok(probs) => (false, Level::Crit, probs.join("; "), false),
                Err(e) => (false, Level::Crit, e, false),
            }
        }
        PartKind::Slo => {
            let path = if sysroot == Path::new("/") { PathBuf::from(&cfg.target) } else { sysroot.join(cfg.target.trim_start_matches('/')) };
            match read_file_into_str(&path, buf, MAX_SYS_FILE_BYTES) {
                Ok(text) if !text.trim().is_empty() => (true, Level::Ok, "slo feed readable".to_owned(), false),
                Ok(_) => (false, Level::Crit, "slo feed empty".to_owned(), false),
                Err(e) => (false, Level::Crit, format!("slo feed unreadable: {e}"), false),
            }
        }
    }
}

/// Reads current process RSS (`VmRSS`) and high-water mark (`VmHWM`) in KiB from `/proc/self/status`.
/// Pure safe std Rust (returns `(None, None)` on non-Linux hosts without `/proc/self/status`).
pub fn self_rss_kib() -> (Option<u64>, Option<u64>) {
    let mut buf = Vec::with_capacity(4096);
    let Ok(text) = read_file_into_str(Path::new("/proc/self/status"), &mut buf, MAX_SYS_FILE_BYTES) else {
        return (None, None);
    };
    let mut vm_rss = None;
    let mut vm_hwm = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            vm_hwm = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }
    (vm_rss, vm_hwm)
}

/// Reads process user + system CPU ticks from `/proc/self/stat` (safe pure std on Linux).
pub fn self_cpu_ticks() -> Option<u64> {
    let mut buf = Vec::with_capacity(1024);
    let text = read_file_into_str(Path::new("/proc/self/stat"), &mut buf, MAX_SYS_FILE_BYTES).ok()?;
    let after_comm = text.rsplit_once(')')?.1;
    let mut cols = after_comm.split_ascii_whitespace();
    // After ')': field 3 is state (idx 0), utime is field 14 (idx 11), stime is field 15 (idx 12).
    let utime = cols.nth(11)?.parse::<u64>().ok()?;
    let stime = cols.next()?.parse::<u64>().ok()?;
    Some(utime.saturating_add(stime))
}

/// Verifies `cgroup::verify_unit_dir` helper stays re-exported for tests/callers.
pub fn check_cgroup_walls(dir: &Path) -> Result<Vec<String>, String> {
    cgroup::verify_unit_dir(dir)
}

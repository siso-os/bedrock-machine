//! Strict configuration parser and wall verifier for `siso-uptime-agent`.

use std::collections::BTreeSet;
use std::path::Path;

use crate::json::{self, JsonValue};
use crate::packet::{Impact, PacketEnv};
use crate::probe::env_deny_hosts;
use crate::state::{PUSH_PART_ID, StatePolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartKind {
    Http,
    Unix,
    Stamp,
    CgroupMemory,
    CgroupCpu,
    CgroupPsi,
    CgroupOom,
    CgroupWalls,
    HostMemory,
    HostCpu,
    HostLoad,
    Deadman,
    Slo,
}

impl PartKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "http" => Some(Self::Http),
            "unix" => Some(Self::Unix),
            "stamp" => Some(Self::Stamp),
            "cgroup_memory" => Some(Self::CgroupMemory),
            "cgroup_cpu" => Some(Self::CgroupCpu),
            "cgroup_psi" => Some(Self::CgroupPsi),
            "cgroup_oom" => Some(Self::CgroupOom),
            "cgroup_walls" | "cgroup" => Some(Self::CgroupWalls),
            "host_memory" | "memory" => Some(Self::HostMemory),
            "host_cpu" => Some(Self::HostCpu),
            "host_load" => Some(Self::HostLoad),
            "deadman" => Some(Self::Deadman),
            "slo" => Some(Self::Slo),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Unix => "unix",
            Self::Stamp => "stamp",
            Self::CgroupMemory => "cgroup_memory",
            Self::CgroupCpu => "cgroup_cpu",
            Self::CgroupPsi => "cgroup_psi",
            Self::CgroupOom => "cgroup_oom",
            Self::CgroupWalls => "cgroup",
            Self::HostMemory => "memory",
            Self::HostCpu => "host_cpu",
            Self::HostLoad => "host_load",
            Self::Deadman => "deadman",
            Self::Slo => "slo",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PartConfig {
    pub id: String,
    pub kind: PartKind,
    pub target: String,
    pub expect: u16,
    pub timeout_ms: u64,
    pub max_age_ms: u64,
    pub warn_pct: f64,
    pub crit_pct: f64,
    pub floor_mib: u64,
    pub swap_warn_pct: u64,
    pub swap_crit_pct: u64,
    pub pressure_resource: PressureResource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureResource {
    Memory,
    Cpu,
}

#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub env: PacketEnv,
    pub parts: Vec<PartConfig>,
    pub quiet: BTreeSet<String>,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub policy: StatePolicy,
    pub release_sha: Option<String>,
    pub last_good_sha: Option<String>,
    pub impact: Impact,
}

pub fn load_config_file(path: &Path) -> Result<WatchdogConfig, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("bad-config: cannot read {}: {e}", path.display()))?;
    parse_config_json(&raw)
}

pub fn parse_config_json(raw: &str) -> Result<WatchdogConfig, String> {
    let val = json::parse(raw).map_err(|e| format!("bad-config: {e}"))?;
    let obj = val.as_object().ok_or_else(|| "bad-config: root must be a JSON object".to_owned())?;

    let env = match obj.get("env").and_then(JsonValue::as_str) {
        Some("dev") => PacketEnv::Dev,
        Some("live") | Some("prod") | None => PacketEnv::Live,
        Some(other) => return Err(format!("bad-config: invalid env '{other}' (expected dev or live)")),
    };

    let parts_arr = obj.get("parts").and_then(JsonValue::as_array).ok_or_else(|| "bad-config: config needs parts[]".to_owned())?;
    let mut parts = Vec::with_capacity(parts_arr.len());
    let mut seen_ids = BTreeSet::new();
    let mut slo_ids = BTreeSet::new();

    for (idx, item) in parts_arr.iter().enumerate() {
        let p = item.as_object().ok_or_else(|| format!("bad-config: parts[{idx}] must be an object"))?;
        let id = req_str(p.get("id"), &format!("parts[{idx}].id"))?;
        if id == PUSH_PART_ID {
            return Err(format!("bad-config: part id cannot be {PUSH_PART_ID}"));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("bad-config: duplicate part id '{id}'"));
        }
        let kind_str = p.get("kind").and_then(JsonValue::as_str).unwrap_or("http");
        let kind = PartKind::parse(kind_str).ok_or_else(|| format!("bad-config: parts[{idx}].kind '{kind_str}' is unknown"))?;
        if kind == PartKind::Slo {
            slo_ids.insert(id.clone());
        }
        let target = req_str(p.get("target"), &format!("parts[{idx}].target"))?;
        if matches!(kind, PartKind::Unix | PartKind::Stamp | PartKind::CgroupWalls) && !target.starts_with('/') {
            return Err(format!("bad-config: parts[{idx}].target must be an absolute path"));
        }
        let expect = opt_u64(p.get("expect"), 200, "expect")?;
        if !(100..=599).contains(&expect) {
            return Err(format!("bad-config: parts[{idx}].expect must be 100..=599"));
        }
        let timeout_ms = opt_u64(p.get("timeoutMs"), 5_000, "timeoutMs")?;
        if timeout_ms == 0 || timeout_ms > 60_000 {
            return Err(format!("bad-config: parts[{idx}].timeoutMs must be in 1..=60000"));
        }
        let max_age_ms = opt_u64(p.get("maxAgeMs"), 450_000, "maxAgeMs")?;
        let warn_pct = opt_f64(p.get("warnPct"), if kind == PartKind::CgroupPsi { 10.0 } else { 65.0 }, "warnPct")?;
        let crit_pct = opt_f64(p.get("critPct"), if kind == PartKind::CgroupPsi { 25.0 } else { 80.0 }, "critPct")?;
        if !(warn_pct > 0.0 && warn_pct < crit_pct && crit_pct <= 100.0) {
            return Err(format!("bad-config: parts[{idx}] warnPct ({warn_pct}) must satisfy 0 < warnPct < critPct ({crit_pct}) <= 100"));
        }
        let floor_mib = opt_u64(p.get("floorMiB"), 512, "floorMiB")?;
        let swap_warn_pct = opt_u64(p.get("swapWarnPct"), 50, "swapWarnPct")?;
        let swap_crit_pct = opt_u64(p.get("swapCritPct"), 80, "swapCritPct")?;
        if !(swap_warn_pct > 0 && swap_warn_pct < swap_crit_pct && swap_crit_pct <= 100) {
            return Err(format!("bad-config: parts[{idx}] swapWarnPct must sit below swapCritPct <= 100"));
        }
        let pressure_resource = match p.get("resource").and_then(JsonValue::as_str) {
            Some("cpu") => PressureResource::Cpu,
            Some("memory") | None => PressureResource::Memory,
            Some(other) => return Err(format!("bad-config: parts[{idx}].resource '{other}' must be 'memory' or 'cpu'")),
        };
        parts.push(PartConfig {
            id,
            kind,
            target,
            expect: expect as u16,
            timeout_ms,
            max_age_ms,
            warn_pct,
            crit_pct,
            floor_mib,
            swap_warn_pct,
            swap_crit_pct,
            pressure_resource,
        });
    }

    let mut quiet = BTreeSet::new();
    if let Some(q_val) = obj.get("quiet") {
        let q_arr = q_val.as_array().ok_or_else(|| "bad-config: quiet must be an array".to_owned())?;
        for item in q_arr {
            let s = item.as_str().ok_or_else(|| "bad-config: quiet entries must be strings".to_owned())?;
            if s == PUSH_PART_ID {
                return Err(format!("push-quiet: {PUSH_PART_ID} can never be quiet"));
            }
            if s.starts_with("slo:") || slo_ids.contains(s) {
                return Err(format!("slo-quiet: '{s}' is an SLO part and can never be quiet"));
            }
            quiet.insert(s.to_owned());
        }
    }

    let mut allow_hosts = read_string_list(obj.get("allowHosts"), "allowHosts")?;
    let mut deny_hosts = read_string_list(obj.get("denyHosts"), "denyHosts")?;
    for h in env_deny_hosts() {
        if !deny_hosts.contains(&h) {
            deny_hosts.push(h);
        }
    }
    if let Ok(env_allow) = std::env::var("SISO_UPTIME_ALLOW_HOSTS") {
        for item in env_allow.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() && !allow_hosts.iter().any(|h| h == trimmed) {
                allow_hosts.push(trimmed.to_owned());
            }
        }
    }

    // Dev safety fence: a dev watchdog must never be wired to people who answer real pages.
    if env == PacketEnv::Dev && obj.get("channels").is_some_and(|ch| ch.as_object().is_none_or(|m| !m.is_empty())) {
        return Err("dev-channels: a dev watchdog must not configure paging channels".to_owned());
    }

    let fails_to_down = opt_u64(obj.get("failsToDown"), 1, "failsToDown")?;
    let oks_to_up = opt_u64(obj.get("oksToUp"), 2, "oksToUp")?;
    if fails_to_down == 0 || oks_to_up == 0 {
        return Err("bad-config: failsToDown and oksToUp must be >= 1".to_owned());
    }
    let cooldown_ms = opt_u64(obj.get("cooldownMs").or_else(|| obj.get("repageMs")), 1_800_000, "cooldownMs")?;
    let flap_flips = opt_u64(obj.get("flapFlips"), 4, "flapFlips")? as usize;
    let flap_window_ms = opt_u64(obj.get("flapWindowMs"), 1_800_000, "flapWindowMs")?;

    let release_sha = obj.get("releaseSha").and_then(JsonValue::as_str).map(str::to_owned).or_else(|| std::env::var("SISO_RELEASE_SHA").ok());
    let last_good_sha = obj.get("lastGoodSha").and_then(JsonValue::as_str).map(str::to_owned).or_else(|| std::env::var("SISO_LAST_GOOD_SHA").ok());
    let impact = match obj.get("impact").and_then(JsonValue::as_object) {
        Some(im) => Impact {
            active_sessions: opt_u64(im.get("activeSessions"), 0, "impact.activeSessions")?,
            active_users: opt_u64(im.get("activeUsers"), 0, "impact.activeUsers")?,
            degraded_parts: 0,
        },
        None => Impact::default(),
    };

    Ok(WatchdogConfig {
        env,
        parts,
        quiet,
        allow_hosts,
        deny_hosts,
        policy: StatePolicy { fails_to_down: fails_to_down as u32, oks_to_up: oks_to_up as u32, cooldown_ms, flap_flips, flap_window_ms },
        release_sha,
        last_good_sha,
        impact,
    })
}

fn req_str(v: Option<&JsonValue>, field: &str) -> Result<String, String> {
    let s = v.and_then(JsonValue::as_str).ok_or_else(|| format!("bad-config: {field} must be a non-empty string"))?;
    if s.is_empty() {
        return Err(format!("bad-config: {field} must be a non-empty string"));
    }
    Ok(s.to_owned())
}

fn opt_u64(v: Option<&JsonValue>, default: u64, field: &str) -> Result<u64, String> {
    match v {
        None => Ok(default),
        Some(jv) => jv.as_u64().ok_or_else(|| format!("bad-config: {field} must be a non-negative integer")),
    }
}

fn opt_f64(v: Option<&JsonValue>, default: f64, field: &str) -> Result<f64, String> {
    match v {
        None => Ok(default),
        Some(jv) => jv.as_f64().ok_or_else(|| format!("bad-config: {field} must be a finite number")),
    }
}

fn read_string_list(v: Option<&JsonValue>, field: &str) -> Result<Vec<String>, String> {
    let Some(jv) = v else {
        return Ok(Vec::new());
    };
    let arr = jv.as_array().ok_or_else(|| format!("bad-config: {field} must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| format!("bad-config: {field} entries must be strings"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_quiet_push_quiet_slo_and_dev_paging_channels() {
        assert!(parse_config_json(r#"{"parts":[],"quiet":["uptime:push"]}"#).is_err());
        assert!(parse_config_json(r#"{"parts":[],"quiet":["slo:checkout-latency"]}"#).is_err());
        assert!(parse_config_json(r#"{"env":"dev","parts":[],"channels":{"pagerUrl":"http://127.0.0.1:9"}}"#).is_err());
        let ok = parse_config_json(r#"{"env":"dev","parts":[{"id":"api","kind":"http","target":"http://127.0.0.1:8080/healthz"}]}"#);
        assert!(ok.is_ok());
    }
}

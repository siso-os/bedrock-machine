//! CLI entrypoint for `siso-uptime-agent`.
//!
//! Subcommands:
//!   once  --config <json> [--sysroot <dir>] [--now-ms <ms>]
//!   watch --config <json> --interval-ms <N> [--sysroot <dir>] [--max-ticks <M>]
//!   bench --ticks <N> [--sysroot <dir>]
//!   --version | --help

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use siso_uptime_agent::config::{load_config_file, parse_config_json};
use siso_uptime_agent::daemon::{WatchdogEngine, self_cpu_ticks, self_rss_kib};
use siso_uptime_agent::probe::now_epoch_ms;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "siso-uptime-agent: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage(io::stderr().lock());
        return Err("missing subcommand (expected once, watch, or bench)".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "once" => cmd_once(rest),
        "watch" => cmd_watch(rest),
        "bench" => cmd_bench(rest),
        "-h" | "--help" | "help" => {
            print_usage(io::stdout().lock());
            Ok(ExitCode::SUCCESS)
        }
        "-V" | "--version" => {
            let _ = writeln!(io::stdout().lock(), "siso-uptime-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        other => {
            print_usage(io::stderr().lock());
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage(mut out: impl Write) {
    let _ = writeln!(
        out,
        "usage:\n  siso-uptime-agent once --config <json> [--sysroot <dir>] [--now-ms <ms>]\n  siso-uptime-agent watch --config <json> --interval-ms <N> [--sysroot <dir>] [--max-ticks <M>]\n  siso-uptime-agent bench --ticks <N> [--sysroot <dir>]\n  siso-uptime-agent --version"
    );
}

fn opt_value<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args.get(i + 1).ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(Some(val.as_str()));
        }
        i += 1;
    }
    Ok(None)
}

fn cmd_once(args: &[String]) -> Result<ExitCode, String> {
    let cfg_path = opt_value(args, "--config")?.ok_or_else(|| "once requires --config <json>".to_owned())?;
    let sysroot = opt_value(args, "--sysroot")?.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
    let now_ms = match opt_value(args, "--now-ms")? {
        Some(raw) => raw.parse::<u64>().map_err(|_| format!("invalid --now-ms '{raw}'"))?,
        None => now_epoch_ms(),
    };
    let cfg = load_config_file(Path::new(cfg_path))?;
    let mut engine = WatchdogEngine::new(cfg, sysroot, now_ms);
    let _ = engine.tick(now_ms);
    let status = engine.render_status_json(now_ms);
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{status}");
    let _ = writeln!(io::stderr(), "{}", engine.render_summary());
    Ok(ExitCode::SUCCESS)
}

fn cmd_watch(args: &[String]) -> Result<ExitCode, String> {
    let cfg_path = opt_value(args, "--config")?.ok_or_else(|| "watch requires --config <json>".to_owned())?;
    let interval_raw = opt_value(args, "--interval-ms")?.ok_or_else(|| "watch requires --interval-ms <N>".to_owned())?;
    let interval_ms = interval_raw.parse::<u64>().map_err(|_| format!("invalid --interval-ms '{interval_raw}'"))?;
    let max_ticks = match opt_value(args, "--max-ticks")? {
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| format!("invalid --max-ticks '{raw}'"))?),
        None => None,
    };
    if interval_ms == 0 && max_ticks.is_none() {
        return Err("--interval-ms 0 needs --max-ticks, or the loop would never rest".to_owned());
    }
    let sysroot = opt_value(args, "--sysroot")?.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
    let cfg = load_config_file(Path::new(cfg_path))?;

    let start_ms = now_epoch_ms();
    let mut engine = WatchdogEngine::new(cfg, sysroot, start_ms);
    let interval = Duration::from_millis(interval_ms);
    let mut tick_idx: u64 = 0;

    loop {
        if max_ticks.is_some_and(|m| tick_idx >= m) {
            break;
        }
        let now_ms = now_epoch_ms();
        let report = engine.tick(now_ms);
        tick_idx += 1;

        if !report.emitted_packets.is_empty() {
            let mut stdout = io::stdout().lock();
            for pkt in &report.emitted_packets {
                let _ = writeln!(stdout, "{}", pkt.to_json_string());
            }
            let _ = stdout.flush();
        }
        if max_ticks.is_none() || tick_idx == 1 || max_ticks == Some(tick_idx) {
            let _ = writeln!(io::stderr(), "tick={tick_idx} {}", engine.render_summary());
        }
        if max_ticks.is_some_and(|m| tick_idx >= m) {
            break;
        }
        if !interval.is_zero() {
            thread::sleep(interval);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_bench(args: &[String]) -> Result<ExitCode, String> {
    let ticks_raw = opt_value(args, "--ticks")?.ok_or_else(|| "bench requires --ticks <N>".to_owned())?;
    let ticks = ticks_raw.parse::<usize>().map_err(|_| format!("invalid --ticks '{ticks_raw}'"))?;
    if ticks == 0 {
        return Err("--ticks must be >= 1".to_owned());
    }

    let provided_sysroot = opt_value(args, "--sysroot")?.map(PathBuf::from);
    let temp_dir = if provided_sysroot.is_none() { Some(create_bench_sysroot()?) } else { None };
    let sysroot = match (&provided_sysroot, &temp_dir) {
        (Some(p), _) => p.clone(),
        (None, Some(t)) => t.clone(),
        (None, None) => PathBuf::from("/"),
    };

    // Real loopback HTTP/1.1 responder on an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let _ = listener.set_nonblocking(true);
    let server = thread::spawn(move || {
        let mut req_buf = [0u8; 512];
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.read(&mut req_buf);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_micros(50));
                }
                Err(_) => break,
            }
        }
    });

    let cfg_json = format!(
        r#"{{"env":"dev","parts":[{{"id":"prod:api","kind":"http","target":"http://127.0.0.1:{port}/healthz","timeoutMs":2000}},{{"id":"host:mem","kind":"host_memory","target":"/proc/meminfo"}},{{"id":"host:cpu","kind":"host_cpu","target":"/proc/stat"}},{{"id":"host:load","kind":"host_load","target":"/proc/loadavg"}},{{"id":"cg:mem","kind":"cgroup_memory","target":"production.slice"}},{{"id":"cg:oom","kind":"cgroup_oom","target":"production.slice"}},{{"id":"cg:psi","kind":"cgroup_psi","target":"production.slice","resource":"memory"}}]}}"#
    );
    let cfg = parse_config_json(&cfg_json)?;
    let mut engine = WatchdogEngine::new(cfg, sysroot, 1_765_396_800_000);

    // Warmup tick for baseline CPU / OOM / socket stack.
    let _ = engine.tick(1_765_396_800_000);
    let (rss_after_warmup, _) = self_rss_kib();
    let cpu_start = self_cpu_ticks();
    let mut latencies_us = Vec::with_capacity(ticks);
    let wall_start = Instant::now();

    for i in 1..=ticks {
        let t0 = Instant::now();
        let _ = engine.tick(1_765_396_800_000 + (i as u64) * 1000);
        latencies_us.push(t0.elapsed().as_micros() as u64);
    }

    let wall_total_ms = wall_start.elapsed().as_secs_f64() * 1000.0;
    let cpu_end = self_cpu_ticks();
    let (rss_after_run, hwm_kib) = self_rss_kib();
    stop.store(true, Ordering::Relaxed);
    let _ = server.join();
    if let Some(dir) = temp_dir {
        let _ = fs::remove_dir_all(dir);
    }

    latencies_us.sort_unstable();
    let sum_us: u128 = latencies_us.iter().map(|&v| u128::from(v)).sum();
    let avg_us = (sum_us / (ticks as u128)) as u64;
    let min_us = latencies_us.first().copied().unwrap_or(0);
    let max_us = latencies_us.last().copied().unwrap_or(0);
    let p50_us = percentile(&latencies_us, 50);
    let p95_us = percentile(&latencies_us, 95);
    let p99_us = percentile(&latencies_us, 99);
    let cpu_ticks = match (cpu_start, cpu_end) {
        (Some(a), Some(b)) => Some(b.saturating_sub(a)),
        _ => None,
    };

    let fmt_opt = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let mut stdout = io::stdout().lock();
    let _ = writeln!(
        stdout,
        "{{\"ticks\":{ticks},\"wall_total_ms\":{wall_total_ms:.3},\"min_us\":{min_us},\"avg_us\":{avg_us},\"p50_us\":{p50_us},\"p95_us\":{p95_us},\"p99_us\":{p99_us},\"max_us\":{max_us},\"rss_warmup_kib\":{},\"rss_final_kib\":{},\"hwm_kib\":{},\"cpu_ticks\":{},\"history_len\":{},\"sent_hashes_len\":{},\"file_buf_cap\":{},\"json_buf_cap\":{}}}",
        fmt_opt(rss_after_warmup),
        fmt_opt(rss_after_run),
        fmt_opt(hwm_kib),
        fmt_opt(cpu_ticks),
        engine.history_len(),
        engine.sent_hashes_len(),
        engine.file_buf_capacity(),
        engine.json_buf_capacity(),
    );
    Ok(ExitCode::SUCCESS)
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn create_bench_sysroot() -> Result<PathBuf, String> {
    let dir = env::temp_dir().join(format!("siso-uptime-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let proc_dir = dir.join("proc");
    let cg_dir = dir.join("sys/fs/cgroup/production.slice");
    fs::create_dir_all(&proc_dir).map_err(|e| format!("mkdir proc: {e}"))?;
    fs::create_dir_all(&cg_dir).map_err(|e| format!("mkdir cgroup: {e}"))?;
    fs::write(proc_dir.join("stat"), "cpu  1000 100 200 8000 100 10 10 0\n").map_err(|e| format!("write stat: {e}"))?;
    fs::write(proc_dir.join("meminfo"), "MemTotal:       16384000 kB\nMemAvailable:   12288000 kB\nSwapTotal:       2097152 kB\nSwapFree:        2097152 kB\n")
        .map_err(|e| format!("write meminfo: {e}"))?;
    fs::write(proc_dir.join("loadavg"), "0.42 0.38 0.31 1/210 4321\n").map_err(|e| format!("write loadavg: {e}"))?;
    fs::write(cg_dir.join("memory.current"), "1073741824\n").map_err(|e| format!("write memory.current: {e}"))?;
    fs::write(cg_dir.join("memory.max"), "15032385536\n").map_err(|e| format!("write memory.max: {e}"))?;
    fs::write(cg_dir.join("memory.high"), "12884901888\n").map_err(|e| format!("write memory.high: {e}"))?;
    fs::write(cg_dir.join("memory.events"), "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n").map_err(|e| format!("write memory.events: {e}"))?;
    fs::write(cg_dir.join("cpu.stat"), "usage_usec 500000\nuser_usec 400000\nsystem_usec 100000\nnr_periods 100\nnr_throttled 0\nthrottled_usec 0\n")
        .map_err(|e| format!("write cpu.stat: {e}"))?;
    fs::write(cg_dir.join("memory.pressure"), "some avg10=0.05 avg60=0.02 avg300=0.01 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
        .map_err(|e| format!("write memory.pressure: {e}"))?;
    Ok(dir)
}

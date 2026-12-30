//! Integration tests covering real loopback TCP/HTTP probes, Unix domain socket probes,
//! synthetic Linux `/proc` & cgroup v2 sysroot trees, incident packet redaction, CLI
//! execution, and a 10,000-tick steady-state zero-growth soak test.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use siso_uptime_agent::config::parse_config_json;
use siso_uptime_agent::daemon::{TICK_HISTORY_CAP, WatchdogEngine, self_rss_kib};
use siso_uptime_agent::json;
use siso_uptime_agent::packet::{Impact, Level, PacketEnv, PacketInput, PacketSource, Why, build_packet, packet_problems, scrub};
use siso_uptime_agent::probe::{probe_http, probe_unix_socket};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("siso-uptime-it-{prefix}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).ok();
    dir
}

fn write_fixture_sysroot(root: &std::path::Path, oom_kill: u64, mem_current: &str, mem_max: &str, mem_psi: &str) {
    let proc_dir = root.join("proc");
    let cg_dir = root.join("sys/fs/cgroup/production.slice");
    let _ = fs::create_dir_all(&proc_dir);
    let _ = fs::create_dir_all(&cg_dir);
    let _ = fs::write(proc_dir.join("stat"), "cpu  1000 100 200 8000 100 10 10 0\n");
    let _ = fs::write(
        proc_dir.join("meminfo"),
        "MemTotal:       16384000 kB\nMemAvailable:   12288000 kB\nSwapTotal:       2097152 kB\nSwapFree:        2097152 kB\n",
    );
    let _ = fs::write(proc_dir.join("loadavg"), "0.50 0.40 0.30 1/200 1234\n");
    let _ = fs::write(cg_dir.join("memory.current"), mem_current);
    let _ = fs::write(cg_dir.join("memory.max"), mem_max);
    let _ = fs::write(cg_dir.join("memory.high"), "max\n");
    let _ = fs::write(cg_dir.join("memory.events"), format!("low 0\nhigh 0\nmax 0\noom {oom_kill}\noom_kill {oom_kill}\n"));
    let _ = fs::write(cg_dir.join("cpu.stat"), "usage_usec 1000\nuser_usec 700\nsystem_usec 300\nnr_periods 10\nnr_throttled 0\nthrottled_usec 0\n");
    let _ = fs::write(cg_dir.join("memory.pressure"), mem_psi);
}

fn spawn_one_shot_http(response: &'static [u8]) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").ok();
    assert!(listener.is_some());
    let Some(listener) = listener else {
        return (0, thread::spawn(|| {}));
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response);
            let _ = stream.flush();
        }
    });
    (port, handle)
}

#[test]
fn real_loopback_http_200_503_hung_and_refused() {
    let (port_ok, h1) = spawn_one_shot_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let res_ok = probe_http(&format!("http://127.0.0.1:{port_ok}/healthz"), 200, Duration::from_secs(2), &[], &[]);
    let _ = h1.join();
    assert!(res_ok.ok);
    assert_eq!(res_ok.detail, "200");

    let (port_503, h2) = spawn_one_shot_http(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let res_503 = probe_http(&format!("http://127.0.0.1:{port_503}/healthz"), 200, Duration::from_secs(2), &[], &[]);
    let _ = h2.join();
    assert!(!res_503.ok);
    assert_eq!(res_503.detail, "503 (want 200)");

    // Hung socket must fail closed within bounded timeout.
    let hung_listener = TcpListener::bind("127.0.0.1:0").ok();
    assert!(hung_listener.is_some());
    if let Some(listener) = hung_listener {
        let port_hung = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let h_hung = thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                thread::sleep(Duration::from_millis(500));
            }
        });
        let t0 = Instant::now();
        let res_hung = probe_http(&format!("http://127.0.0.1:{port_hung}/healthz"), 200, Duration::from_millis(120), &[], &[]);
        let elapsed = t0.elapsed();
        assert!(!res_hung.ok);
        assert!(res_hung.detail.starts_with("no answer:"));
        assert!(elapsed < Duration::from_millis(450));
        let _ = h_hung.join();
    }

    // Closed port (bind then drop to grab an unused ephemeral port).
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").ok();
        l.and_then(|x| x.local_addr().ok().map(|a| a.port())).unwrap_or(1)
    };
    let res_refused = probe_http(&format!("http://127.0.0.1:{closed_port}/healthz"), 200, Duration::from_millis(500), &[], &[]);
    assert!(!res_refused.ok);
    assert!(res_refused.detail.starts_with("no answer:"));

    // Deny-list guard rejects blocked host before any socket connect.
    let deny = vec!["guarded.example.test".to_owned()];
    let allow = vec!["guarded.example.test".to_owned()];
    let res_denied = probe_http("http://guarded.example.test/healthz", 200, Duration::from_millis(200), &allow, &deny);
    assert!(!res_denied.ok);
    assert!(res_denied.detail.contains("deny list"));
}

#[cfg(unix)]
#[test]
fn real_unix_domain_socket_liveness_and_failures() {
    use std::os::unix::net::UnixListener;

    let dir = temp_dir("unix");
    let sock_path = dir.join("service.sock");
    let listener = UnixListener::bind(&sock_path).ok();
    assert!(listener.is_some());
    if let Some(listener) = listener {
        let handle = thread::spawn(move || {
            let _ = listener.accept();
        });
        let ok = probe_unix_socket(sock_path.to_str().unwrap_or(""), Duration::from_secs(1));
        let _ = handle.join();
        assert!(ok.ok);
        assert_eq!(ok.detail, "socket alive");
    }

    // Missing socket fails closed.
    let missing = dir.join("absent.sock");
    let miss_res = probe_unix_socket(missing.to_str().unwrap_or(""), Duration::from_secs(1));
    assert!(!miss_res.ok);

    // Regular file is rejected as not a unix socket.
    let regular = dir.join("not-a-socket");
    let _ = fs::write(&regular, "plain");
    let reg_res = probe_unix_socket(regular.to_str().unwrap_or(""), Duration::from_secs(1));
    assert!(!reg_res.ok);
    assert!(reg_res.detail.contains("not a unix socket"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cgroup_oom_kill_triggers_immediate_p0_packet_bypassing_debounce() {
    let dir = temp_dir("oom");
    write_fixture_sysroot(
        &dir,
        0,
        "1073741824\n",
        "max\n",
        "some avg10=0.10 avg60=0.05 avg300=0.01 total=10\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );

    let cfg = parse_config_json(
        r#"{
            "env": "dev",
            "failsToDown": 5,
            "oksToUp": 2,
            "releaseSha": "abcdef1234567",
            "lastGoodSha": "0000000abcdef",
            "parts": [
                {"id": "app:oom", "kind": "cgroup_oom", "target": "production.slice"},
                {"id": "app:mem", "kind": "cgroup_memory", "target": "production.slice"},
                {"id": "app:psi", "kind": "cgroup_psi", "target": "production.slice", "resource": "memory"}
            ]
        }"#,
    );
    assert!(cfg.is_ok());
    let Ok(cfg) = cfg else { return };
    let mut engine = WatchdogEngine::new(cfg, dir.clone(), 1_765_396_800_000);

    // Tick 1: baseline taken, all healthy.
    let r1 = engine.tick(1_765_396_800_000);
    assert!(!r1.overall_red);
    assert!(r1.emitted_packets.is_empty());

    // Simulate an OOM kill counter jump from 0 -> 1.
    write_fixture_sysroot(
        &dir,
        1,
        "1073741824\n",
        "max\n",
        "some avg10=0.10 avg60=0.05 avg300=0.01 total=10\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );

    // Even with failsToDown = 5, OOM kill escalates immediately to P0 on the very first tick.
    let r2 = engine.tick(1_765_396_801_000);
    assert!(r2.overall_red);
    assert_eq!(r2.emitted_packets.len(), 1);
    let pkt = &r2.emitted_packets[0];
    assert_eq!(pkt.why, Why::OomKill);
    assert_eq!(pkt.severity, siso_uptime_agent::packet::Severity::P0);
    assert!(packet_problems(pkt).is_empty());

    // Corrupt PSI file fails closed without panic.
    let _ = fs::write(dir.join("sys/fs/cgroup/production.slice/memory.pressure"), "GARBAGE\n");
    let r3 = engine.tick(1_765_396_802_000);
    assert!(r3.overall_red);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn planted_secret_scrubber_strips_rtmp_keys_bearer_sk_and_emails() {
    let raw = "rtmp://relay.example.test/live/secret_key_xyz987654?sig=deadbeef Authorization: Bearer tok_super_secret_99999 sk-fake_api_key_1234567890 admin@example.test +1-555-010-2030";
    let cleaned = scrub(raw, 500);
    assert!(!cleaned.contains("secret_key_xyz987654"));
    assert!(!cleaned.contains("deadbeef"));
    assert!(!cleaned.contains("tok_super_secret_99999"));
    assert!(!cleaned.contains("sk-fake_api_key_1234567890"));
    assert!(!cleaned.contains("admin@example.test"));
    assert!(!cleaned.contains("2030"));
    assert_eq!(scrub(&cleaned, 500), cleaned);

    let pkt = build_packet(&PacketInput {
        key: "rtmp:push:1:down",
        at_ms: 1_765_396_800_000,
        env: PacketEnv::Dev,
        source: PacketSource::Watchdog,
        part: "rtmp:push",
        what: raw,
        why: Why::HttpUnreachable,
        level: Level::Crit,
        impact: Impact { active_sessions: 1, active_users: 5, degraded_parts: 1 },
        release_sha: Some("abcdef1234567"),
        last_good_sha: Some("1234567abcdef"),
    });
    let serialized = pkt.to_json_string();
    assert!(!serialized.contains("secret_key_xyz987654"));
    assert!(!serialized.contains("tok_super_secret_99999"));
    assert!(!serialized.contains("sk-fake_api_key_1234567890"));
    assert!(!serialized.contains("admin@example.test"));
    assert!(packet_problems(&pkt).is_empty());
}

#[test]
fn ten_thousand_tick_soak_keeps_bounded_memory_and_deterministic_status() {
    let dir = temp_dir("soak");
    write_fixture_sysroot(
        &dir,
        0,
        "1073741824\n",
        "15032385536\n",
        "some avg10=0.05 avg60=0.02 avg300=0.01 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    let cfg = parse_config_json(
        r#"{
            "env": "dev",
            "parts": [
                {"id": "host:mem", "kind": "host_memory", "target": "/proc/meminfo"},
                {"id": "host:cpu", "kind": "host_cpu", "target": "/proc/stat"},
                {"id": "host:load", "kind": "host_load", "target": "/proc/loadavg"},
                {"id": "cg:mem", "kind": "cgroup_memory", "target": "production.slice"},
                {"id": "cg:oom", "kind": "cgroup_oom", "target": "production.slice"},
                {"id": "cg:cpu", "kind": "cgroup_cpu", "target": "production.slice"},
                {"id": "cg:psi", "kind": "cgroup_psi", "target": "production.slice", "resource": "memory"}
            ]
        }"#,
    );
    assert!(cfg.is_ok());
    let Ok(cfg) = cfg else { return };
    let mut engine = WatchdogEngine::new(cfg, dir.clone(), 1_765_396_800_000);

    // Warm up and record buffer capacities + RSS.
    for i in 0..100u64 {
        let _ = engine.tick(1_765_396_800_000 + i * 1000);
    }
    let file_cap_before = engine.file_buf_capacity();
    let status_before = engine.render_status_json(1_765_396_900_000).to_owned();
    let json_cap_before = engine.json_buf_capacity();
    let (rss_before, _) = self_rss_kib();

    for i in 100..10_000u64 {
        let rep = engine.tick(1_765_396_800_000 + i * 1000);
        assert!(!rep.overall_red);
        assert!(rep.emitted_packets.is_empty());
    }

    let status_after = engine.render_status_json(1_765_396_900_000).to_owned();
    let (rss_after, _) = self_rss_kib();

    assert_eq!(engine.tick_count, 10_000);
    assert_eq!(engine.history_len(), TICK_HISTORY_CAP);
    assert_eq!(engine.file_buf_capacity(), file_cap_before);
    assert_eq!(engine.json_buf_capacity(), json_cap_before);
    assert_eq!(status_before, status_after);
    if let (Some(before), Some(after)) = (rss_before, rss_after) {
        assert!(after <= before + 256, "RSS grew unexpectedly: before={before} KiB after={after} KiB");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_once_watch_and_bench_produce_valid_json() {
    let bin = env!("CARGO_BIN_EXE_siso-uptime-agent");
    let dir = temp_dir("cli");
    write_fixture_sysroot(
        &dir,
        0,
        "1073741824\n",
        "15032385536\n",
        "some avg10=0.05 avg60=0.02 avg300=0.01 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    let cfg_path = dir.join("cfg.json");
    let _ = fs::write(
        &cfg_path,
        r#"{"env":"dev","parts":[{"id":"host:mem","kind":"host_memory","target":"/proc/meminfo"},{"id":"cg:oom","kind":"cgroup_oom","target":"production.slice"}]}"#,
    );

    let once_out = Command::new(bin)
        .args(["once", "--config", cfg_path.to_str().unwrap_or(""), "--sysroot", dir.to_str().unwrap_or(""), "--now-ms", "1765396800000"])
        .output();
    assert!(once_out.is_ok());
    if let Ok(out) = once_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed = json::parse(stdout.trim());
        assert!(parsed.is_ok());
        assert_eq!(
            parsed.ok().and_then(|v| v.as_object().and_then(|m| m.get("overall")).and_then(|o| o.as_str()).map(str::to_owned)).as_deref(),
            Some("green")
        );
    }

    let watch_out = Command::new(bin)
        .args(["watch", "--config", cfg_path.to_str().unwrap_or(""), "--sysroot", dir.to_str().unwrap_or(""), "--interval-ms", "0", "--max-ticks", "5"])
        .output();
    assert!(watch_out.is_ok());
    if let Ok(out) = watch_out {
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("watchdog GREEN 2/2 up"));
    }

    let bench_out = Command::new(bin).args(["bench", "--ticks", "25"]).output();
    assert!(bench_out.is_ok());
    if let Ok(out) = bench_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed = json::parse(stdout.trim());
        assert!(parsed.is_ok());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_version_help_and_refusals() {
    let bin = env!("CARGO_BIN_EXE_siso-uptime-agent");
    for flag in ["--version", "-V"] {
        let out = Command::new(bin).arg(flag).output();
        assert!(out.as_ref().is_ok_and(|o| o.status.success()));
        let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        assert_eq!(text, format!("siso-uptime-agent {}\n", env!("CARGO_PKG_VERSION")));
    }
    let help = Command::new(bin).arg("--help").output();
    assert!(help.is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"usage:")));

    let dir = temp_dir("refuse");
    let cfg = dir.join("cfg.json");
    let _ = fs::write(&cfg, r#"{"env":"dev","parts":[]}"#);
    let path = cfg.to_str().unwrap_or("");
    for args in [&[][..], &["no-such-command"][..], &["once"][..], &["watch", "--config", path, "--interval-ms", "0"][..]] {
        let out = Command::new(bin).args(args).output();
        assert_eq!(out.ok().and_then(|o| o.status.code()), Some(2), "{args:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

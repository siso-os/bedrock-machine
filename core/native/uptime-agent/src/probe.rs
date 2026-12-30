//! Pure-std loopback HTTP/1.1 health probes, Unix domain socket IPC liveness probes,
//! and heartbeat stamp checks.
//!
//! Strictly enforces URL fencing: only `http://`, no credentials in URL, deny-list
//! checked first (populated from config or `SISO_UPTIME_DENY_HOSTS`, never
//! hardcoded with real domains), and loopback-only unless explicitly allowlisted.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::packet::Level;

const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const HTTP_READ_STACK_BUF: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub level: Level,
    pub detail: String,
    pub immediate: bool,
}

impl ProbeOutcome {
    pub fn ok(detail: String) -> Self {
        Self { ok: true, level: Level::Ok, detail, immediate: false }
    }

    pub fn crit(detail: String) -> Self {
        Self { ok: false, level: Level::Crit, detail, immediate: false }
    }
}

/// Parsed and fenced HTTP target URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Validates an HTTP probe URL against scheme, credential, deny-list, and allowlist walls.
pub fn fence_url(raw: &str, allow_hosts: &[String], deny_hosts: &[String]) -> Result<FencedUrl, String> {
    let Some(after_scheme) = raw.strip_prefix("http://") else {
        if raw.starts_with("https://") {
            return Err("host-fence: https:// is not supported by zero-dep probe (use loopback http://)".to_owned());
        }
        return Err("host-fence: only http:// is permitted".to_owned());
    };
    let (authority, path_and_query) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => {
            let (auth, tail) = after_scheme.split_at(idx);
            let clean = match tail.find('#') {
                Some(h) => &tail[..h],
                None => tail,
            };
            let pq = if clean.is_empty() {
                "/"
            } else if clean.starts_with('?') {
                // Normalized below.
                clean
            } else {
                clean
            };
            (auth, pq)
        }
        None => (after_scheme, "/"),
    };
    if authority.is_empty() {
        return Err("host-fence: empty authority".to_owned());
    }
    if authority.contains('@') {
        return Err("host-fence: credentials in URL are refused".to_owned());
    }
    let (host, port) = parse_host_port(authority)?;
    let norm_host = normalize_host(&host);
    if norm_host.is_empty() {
        return Err("host-fence: empty host".to_owned());
    }
    // Deny-list always wins over allow-list.
    if is_denied(&norm_host, deny_hosts) {
        return Err(format!("host-fence: {norm_host} is on deny list"));
    }
    let allowed = is_loopback_host(&norm_host) || allow_hosts.iter().any(|h| normalize_host(h) == norm_host);
    if !allowed {
        return Err(format!("host-fence: {norm_host} is not loopback or allow-listed"));
    }
    let pq = if path_and_query.starts_with('?') { format!("/{path_and_query}") } else { path_and_query.to_owned() };
    if pq.bytes().any(|b| b == b'\r' || b == b'\n' || b < 0x20) {
        return Err("host-fence: control characters in request target".to_owned());
    }
    Ok(FencedUrl { host: norm_host, port, path_and_query: pq })
}

fn parse_host_port(authority: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("host-fence: unterminated IPv6 literal".to_owned());
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            80
        } else if let Some(ps) = after.strip_prefix(':') {
            parse_port(ps)?
        } else {
            return Err("host-fence: invalid IPv6 authority".to_owned());
        };
        return Ok((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, ps)) if !h.contains(':') => Ok((h.to_owned(), parse_port(ps)?)),
        Some(_) => Err("host-fence: bare IPv6 host must be bracketed".to_owned()),
        None => Ok((authority.to_owned(), 80)),
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    let p = s.parse::<u16>().map_err(|_| format!("host-fence: invalid port {s}"))?;
    if p == 0 {
        return Err("host-fence: port 0 is invalid".to_owned());
    }
    Ok(p)
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_loopback_host(norm_host: &str) -> bool {
    if norm_host == "localhost" || norm_host == "127.0.0.1" || norm_host == "::1" {
        return true;
    }
    match norm_host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn is_denied(norm_host: &str, deny_hosts: &[String]) -> bool {
    for raw in deny_hosts {
        let d = normalize_host(raw);
        if d.is_empty() {
            continue;
        }
        if norm_host == d || norm_host.ends_with(&format!(".{d}")) {
            return true;
        }
    }
    false
}

/// Collects deny-list hosts from the `SISO_UPTIME_DENY_HOSTS` environment variable.
pub fn env_deny_hosts() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(val) = std::env::var("SISO_UPTIME_DENY_HOSTS") {
        for item in val.split([',', ' ', '\t']) {
            let norm = normalize_host(item);
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Executes a bounded HTTP/1.1 GET probe against a fenced URL.
/// Returns `"200"` on expected status, `"503 (want 200)"` on mismatch, and `"no answer: ..."`
/// on connection refused, timeout, or invalid HTTP response.
pub fn probe_http(raw_url: &str, expect_status: u16, timeout: Duration, allow_hosts: &[String], deny_hosts: &[String]) -> ProbeOutcome {
    let fenced = match fence_url(raw_url, allow_hosts, deny_hosts) {
        Ok(u) => u,
        Err(msg) => return ProbeOutcome::crit(msg),
    };
    let addr = match resolve_addr(&fenced.host, fenced.port) {
        Ok(a) => a,
        Err(msg) => return ProbeOutcome::crit(format!("no answer: {msg}")),
    };
    let deadline = Instant::now() + timeout;
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::crit(format!("no answer: {e}")),
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return ProbeOutcome::crit("no answer: timed out".to_owned());
    }
    let _ = stream.set_write_timeout(Some(remaining));
    let _ = stream.set_nodelay(true);

    let host_hdr = if fenced.host.contains(':') { format!("[{}]:{}", fenced.host, fenced.port) } else { format!("{}:{}", fenced.host, fenced.port) };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: siso-uptime-agent/{}\r\n\r\n",
        fenced.path_and_query,
        env!("CARGO_PKG_VERSION")
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return ProbeOutcome::crit(format!("no answer: write failed: {e}"));
    }

    let mut buf = [0u8; HTTP_READ_STACK_BUF];
    let mut total = 0usize;
    let mut status_code: Option<u16> = None;

    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return ProbeOutcome::crit("no answer: read timeout".to_owned());
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if let Some(pos) = find_crlf(&buf[..total]) {
                    let line = &buf[..pos];
                    status_code = parse_http_status_line(line);
                    break;
                }
                if total >= MAX_HTTP_HEADER_BYTES || total == buf.len() {
                    return ProbeOutcome::crit("no answer: HTTP status line too long".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return ProbeOutcome::crit(format!("no answer: {e}")),
        }
    }

    match status_code {
        Some(code) if code == expect_status => ProbeOutcome::ok(code.to_string()),
        Some(code) => ProbeOutcome::crit(format!("{code} (want {expect_status})")),
        None => ProbeOutcome::crit("no answer: invalid HTTP status line".to_owned()),
    }
}

fn resolve_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if host == "localhost" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if host == "127.0.0.1" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if host == "::1" {
        return Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs().map_err(|e| format!("resolve failed: {e}"))?.next().ok_or_else(|| "no addresses resolved".to_owned())
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return Some(if i > 0 && bytes[i - 1] == b'\r' { i - 1 } else { i });
        }
        i += 1;
    }
    None
}

/// Strictly parses `HTTP/1.x NNN[ reason]`. Rejects non-3-digit codes and non-HTTP/1 responses.
pub fn parse_http_status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let minor = *rest.first()?;
    if minor != b'0' && minor != b'1' {
        return None;
    }
    let after_ver = rest.get(1..)?;
    let after_sp = after_ver.strip_prefix(b" ")?;
    if after_sp.len() < 3 {
        return None;
    }
    let digits = &after_sp[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if let Some(&next) = after_sp.get(3)
        && next != b' '
        && next != b'\t'
    {
        return None;
    }
    let code = u16::from(digits[0] - b'0') * 100 + u16::from(digits[1] - b'0') * 10 + u16::from(digits[2] - b'0');
    if (100..=599).contains(&code) { Some(code) } else { None }
}

/// Checks a Unix domain socket IPC endpoint.
#[cfg(unix)]
pub fn probe_unix_socket(socket_path: &str, timeout: Duration) -> ProbeOutcome {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    if !socket_path.starts_with('/') {
        return ProbeOutcome::crit("unix socket path must be absolute".to_owned());
    }
    let path = Path::new(socket_path);
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) => return ProbeOutcome::crit(format!("no answer: socket {socket_path}: {e}")),
    };
    if !meta.file_type().is_socket() {
        return ProbeOutcome::crit(format!("no answer: {socket_path} is not a unix socket"));
    }
    let stream = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::crit(format!("no answer: socket connect failed: {e}")),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.shutdown(std::net::Shutdown::Both);
    ProbeOutcome::ok("socket alive".to_owned())
}

#[cfg(not(unix))]
pub fn probe_unix_socket(socket_path: &str, _timeout: Duration) -> ProbeOutcome {
    ProbeOutcome::crit(format!("unix sockets unsupported on this platform: {socket_path}"))
}

/// Heartbeat stamp file check (`kind: "stamp"`).
pub fn probe_stamp(path: &Path, now_ms: u64, max_age_ms: u64) -> ProbeOutcome {
    let meta = match path.metadata() {
        Ok(m) => m,
        Err(_) => return ProbeOutcome::crit(format!("{} missing", path.display())),
    };
    let modified = match meta.modified() {
        Ok(t) => t,
        Err(e) => return ProbeOutcome::crit(format!("{} mtime unreadable: {e}", path.display())),
    };
    let mtime_ms = match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    };
    let age_ms = now_ms.saturating_sub(mtime_ms);
    if age_ms <= max_age_ms {
        ProbeOutcome::ok(format!("{} s old", (age_ms + 500) / 1000))
    } else {
        ProbeOutcome::crit(format!("late: last report {} s ago (max {})", (age_ms + 500) / 1000, max_age_ms / 1000))
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_urls_strictly_and_checks_deny_list_before_allow_list() {
        let allow = vec!["allowed.internal.test".to_owned(), "blocked.example.test".to_owned()];
        let deny = vec!["blocked.example.test".to_owned()];

        assert!(fence_url("http://127.0.0.1:8080/healthz", &allow, &deny).is_ok());
        assert!(fence_url("http://localhost:9090/ready?full=1", &allow, &deny).is_ok());
        assert!(fence_url("http://[::1]:8080/healthz", &allow, &deny).is_ok());
        assert!(fence_url("http://allowed.internal.test/ok", &allow, &deny).is_ok());

        // Deny beats allow, including subdomains.
        assert!(fence_url("http://blocked.example.test/healthz", &allow, &deny).is_err());
        assert!(fence_url("http://sub.blocked.example.test/healthz", &allow, &deny).is_err());
        // Non-allowlisted host refused.
        assert!(fence_url("http://other.example.test/healthz", &allow, &deny).is_err());
        // Credentials and non-http refused.
        assert!(fence_url("http://user:pass@127.0.0.1:8080/healthz", &allow, &deny).is_err());
        assert!(fence_url("https://127.0.0.1:8080/healthz", &allow, &deny).is_err());
        assert!(fence_url("file:///etc/passwd", &allow, &deny).is_err());
    }

    #[test]
    fn parses_http_status_lines_strictly() {
        assert_eq!(parse_http_status_line(b"HTTP/1.1 200 OK"), Some(200));
        assert_eq!(parse_http_status_line(b"HTTP/1.0 503 Service Unavailable"), Some(503));
        assert_eq!(parse_http_status_line(b"HTTP/1.1 204"), Some(204));
        assert_eq!(parse_http_status_line(b"HTTP/2.0 200 OK"), None);
        assert_eq!(parse_http_status_line(b"HTTP/1.1 2000 OK"), None);
        assert_eq!(parse_http_status_line(b"GARBAGE"), None);
    }
}

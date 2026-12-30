//! Canonical incident packet emitter (`siso-machine/incident-packet@1`) and secret scrubber.
//!
//! Every packet is one JSON object that is safe to forward: its text is scrubbed (strictly
//! idempotently), and its suggested command comes from a fixed list of read-only commands.

use std::fmt::Write as _;

use crate::json::write_json_string;
use crate::{fnv1a, format_iso8601_ms};

pub const PACKET_SCHEMA: &str = "siso-machine/incident-packet@1";
pub const ROUTE_ORDER: [&str; 2] = ["operator", "oncall"];
pub const REDACTED: &str = "[redacted]";
pub const EMAIL_PLACEHOLDER: &str = "[email]";
pub const PHONE_PLACEHOLDER: &str = "[phone]";
pub const DEFAULT_MAX_TEXT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Crit,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Crit => "crit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    P0,
    P1,
    P2,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketEnv {
    Dev,
    Live,
}

impl PacketEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Live => "live",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketSource {
    Watchdog,
    Alert,
    Deadman,
    Canary,
}

impl PacketSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Watchdog => "watchdog",
            Self::Alert => "alert",
            Self::Deadman => "deadman",
            Self::Canary => "canary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    HostUnreachable,
    Disk80,
    Disk65,
    MemoryPressure,
    OomKill,
    SystemdFailed,
    SisoDiskDegraded,
    UnreadAlertBacklog,
    Http5xx,
    HttpUnreachable,
    HttpStatus,
    StampLate,
    CgroupWalls,
    PagingPathDown,
    Flapping,
    Unknown,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostUnreachable => "host-unreachable",
            Self::Disk80 => "disk>=80%",
            Self::Disk65 => "disk>=65%",
            Self::MemoryPressure => "memory-pressure",
            Self::OomKill => "oom-kill",
            Self::SystemdFailed => "systemd-failed",
            Self::SisoDiskDegraded => "siso-disk-degraded",
            Self::UnreadAlertBacklog => "unread-alert-backlog",
            Self::Http5xx => "http-5xx",
            Self::HttpUnreachable => "http-unreachable",
            Self::HttpStatus => "http-status",
            Self::StampLate => "stamp-late",
            Self::CgroupWalls => "cgroup-walls",
            Self::PagingPathDown => "paging-path-down",
            Self::Flapping => "flapping",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Application,
    Data,
    Network,
    Host,
}

impl Owner {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Data => "data",
            Self::Network => "network",
            Self::Host => "host",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Impact {
    pub active_sessions: u64,
    pub active_users: u64,
    pub degraded_parts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentPacket {
    pub schema: &'static str,
    pub id: String,
    pub at: String,
    pub env: PacketEnv,
    pub severity: Severity,
    pub source: PacketSource,
    pub part: String,
    pub what: String,
    pub why: Why,
    pub impact: Impact,
    pub release_sha: Option<String>,
    pub last_good_sha: Option<String>,
    pub owner_hint: Owner,
    pub inspect_cmd: &'static str,
    pub route_order: [&'static str; 2],
}

impl IncidentPacket {
    /// Writes canonical JSON with a fixed field order.
    pub fn write_json(&self, out: &mut String) {
        out.push_str("{\"schema\":");
        write_json_string(out, self.schema);
        out.push_str(",\"id\":");
        write_json_string(out, &self.id);
        out.push_str(",\"at\":");
        write_json_string(out, &self.at);
        out.push_str(",\"env\":");
        write_json_string(out, self.env.as_str());
        out.push_str(",\"severity\":");
        write_json_string(out, self.severity.as_str());
        out.push_str(",\"source\":");
        write_json_string(out, self.source.as_str());
        out.push_str(",\"part\":");
        write_json_string(out, &self.part);
        out.push_str(",\"what\":");
        write_json_string(out, &self.what);
        out.push_str(",\"why\":");
        write_json_string(out, self.why.as_str());
        out.push_str(",\"impact\":{\"activeSessions\":");
        let _ = write!(out, "{}", self.impact.active_sessions);
        out.push_str(",\"activeUsers\":");
        let _ = write!(out, "{}", self.impact.active_users);
        out.push_str(",\"degradedParts\":");
        let _ = write!(out, "{}", self.impact.degraded_parts);
        out.push_str("},\"releaseSha\":");
        match self.release_sha.as_deref() {
            Some(sha) => write_json_string(out, sha),
            None => out.push_str("null"),
        }
        out.push_str(",\"lastGoodSha\":");
        match self.last_good_sha.as_deref() {
            Some(sha) => write_json_string(out, sha),
            None => out.push_str("null"),
        }
        out.push_str(",\"ownerHint\":");
        write_json_string(out, self.owner_hint.as_str());
        out.push_str(",\"inspectCmd\":");
        write_json_string(out, self.inspect_cmd);
        out.push_str(",\"routeOrder\":[\"operator\",\"oncall\"]}");
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(384);
        self.write_json(&mut out);
        out
    }

    /// Three single-line summary lines for a chat or text-message notifier.
    pub fn summary_lines(&self) -> [String; 3] {
        let line1 = truncate_chars(&format!("INCIDENT {} {} [{}]: {}", self.severity.as_str(), self.id, self.env.as_str(), self.what), 200);
        let line2 = format!(
            "impact: {} active session(s), {} user(s), {} part(s) degraded",
            self.impact.active_sessions, self.impact.active_users, self.impact.degraded_parts
        );
        let rel = self.release_sha.as_deref().map(|s| &s[..s.len().min(12)]).unwrap_or("unknown");
        let line3 = format!("release {rel}; owner {}", self.owner_hint.as_str());
        [line1, line2, line3]
    }
}

pub struct PacketInput<'a> {
    pub key: &'a str,
    pub at_ms: u64,
    pub env: PacketEnv,
    pub source: PacketSource,
    pub part: &'a str,
    pub what: &'a str,
    pub why: Why,
    pub level: Level,
    pub impact: Impact,
    pub release_sha: Option<&'a str>,
    pub last_good_sha: Option<&'a str>,
}

pub fn build_packet(input: &PacketInput<'_>) -> IncidentPacket {
    let release_sha = input.release_sha.and_then(valid_sha).map(str::to_owned);
    let last_good_sha = input.last_good_sha.and_then(valid_sha).map(str::to_owned);
    let id_hash = fnv1a(input.key);
    let id = format!("inc-{id_hash:08x}");
    let severity = severity_of(input.why, input.level, input.impact);
    let owner_hint = owner_of(input.part);
    let inspect_cmd = inspect_cmd_of(input.why);
    IncidentPacket {
        schema: PACKET_SCHEMA,
        id,
        at: format_iso8601_ms(input.at_ms),
        env: input.env,
        severity,
        source: input.source,
        part: scrub(input.part, 120),
        what: scrub(input.what, DEFAULT_MAX_TEXT),
        why: input.why,
        impact: input.impact,
        release_sha,
        last_good_sha,
        owner_hint,
        inspect_cmd,
        route_order: ROUTE_ORDER,
    }
}

pub fn valid_sha(s: &str) -> Option<&str> {
    if (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { Some(s) } else { None }
}

pub fn source_of(kind: &str) -> PacketSource {
    if kind == "alerts" { PacketSource::Alert } else { PacketSource::Watchdog }
}

pub fn why_of(kind: &str, detail: &str, level: Level, event: &str) -> Why {
    if event == "flapping" {
        return Why::Flapping;
    }
    match kind {
        "disk" => {
            if level == Level::Warn {
                Why::Disk65
            } else {
                Why::Disk80
            }
        }
        "memory" | "host_memory" | "cgroup_memory" | "cgroup_psi" | "host_cpu" | "cgroup_cpu" | "host_load" => Why::MemoryPressure,
        "oom" | "cgroup_oom" => {
            if level == Level::Warn {
                Why::MemoryPressure
            } else {
                Why::OomKill
            }
        }
        "units" => Why::SystemdFailed,
        "siso-disk" => Why::SisoDiskDegraded,
        "alerts" => Why::UnreadAlertBacklog,
        "cgroup" | "cgroup_walls" => Why::CgroupWalls,
        "stamp" | "deadman" => Why::StampLate,
        "push" => Why::PagingPathDown,
        "unix" => Why::HttpUnreachable,
        "http" => {
            if is_5xx_prefix(detail) {
                Why::Http5xx
            } else if detail.starts_with("no answer") {
                Why::HttpUnreachable
            } else {
                Why::HttpStatus
            }
        }
        _ => Why::Unknown,
    }
}

fn is_5xx_prefix(detail: &str) -> bool {
    let bytes = detail.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    if bytes[0] != b'5' || !bytes[1].is_ascii_digit() || !bytes[2].is_ascii_digit() {
        return false;
    }
    bytes.get(3).is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

/// Guesses which kind of owner a part belongs to from the words in its id (`db:primary`, `host:mem`).
pub fn owner_of(part: &str) -> Owner {
    let lower = part.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| contains_word(&lower, w));
    if has(&["db", "database", "postgres", "pg", "mysql", "sqlite", "redis", "queue", "backup"]) {
        return Owner::Data;
    }
    if has(&["net", "dns", "tls", "proxy", "gateway", "ingress", "tunnel", "vpn"]) {
        return Owner::Network;
    }
    if has(&["host", "cg", "cgroup", "disk", "mem", "memory", "cpu", "load", "psi", "oom", "units", "uptime"]) {
        return Owner::Host;
    }
    Owner::Application
}

pub fn severity_of(why: Why, level: Level, impact: Impact) -> Severity {
    if matches!(why, Why::HostUnreachable | Why::PagingPathDown | Why::OomKill | Why::Disk80) || (level == Level::Crit && impact.active_sessions > 0) {
        return Severity::P0;
    }
    if level == Level::Warn || why == Why::Disk65 { Severity::P2 } else { Severity::P1 }
}

/// Read-only commands a packet may suggest. Nothing that changes a machine belongs here.
pub const INSPECT_COMMANDS: [&str; 6] =
    ["df -Pk", "free -m", "journalctl -k --no-pager -n 200 --grep oom", "systemctl --failed --no-pager", "ip -brief address", "ss -ltn"];

/// Picks the first read-only command a person should run. A packet never suggests a rollback:
/// going back is a decision for the signed release receiver, not for a watchdog.
pub fn inspect_cmd_of(why: Why) -> &'static str {
    match why {
        Why::Disk80 | Why::Disk65 | Why::SisoDiskDegraded => INSPECT_COMMANDS[0],
        Why::MemoryPressure => INSPECT_COMMANDS[1],
        Why::OomKill => INSPECT_COMMANDS[2],
        Why::HostUnreachable | Why::PagingPathDown => INSPECT_COMMANDS[4],
        Why::Http5xx | Why::HttpUnreachable | Why::HttpStatus => INSPECT_COMMANDS[5],
        _ => INSPECT_COMMANDS[3],
    }
}

/// Validates safety invariants of an emitted incident packet.
/// Returns an empty vector when valid; otherwise lists every violated rule.
pub fn packet_problems(pkt: &IncidentPacket) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if pkt.schema != PACKET_SCHEMA {
        bad.push("schema");
    }
    if pkt.id.len() != 12 || !pkt.id.starts_with("inc-") || !pkt.id[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        bad.push("id");
    }
    if pkt.at.is_empty() {
        bad.push("at");
    }
    if scrub(&pkt.part, 10_000) != pkt.part {
        bad.push("part is not scrubbed text");
    }
    if scrub(&pkt.what, 10_000) != pkt.what {
        bad.push("what is not scrubbed text");
    }
    if pkt.release_sha.as_deref().is_some_and(|s| valid_sha(s).is_none()) {
        bad.push("releaseSha");
    }
    if pkt.last_good_sha.as_deref().is_some_and(|s| valid_sha(s).is_none()) {
        bad.push("lastGoodSha");
    }
    if !INSPECT_COMMANDS.contains(&pkt.inspect_cmd) {
        bad.push("inspectCmd is not a known read-only command");
    }
    if pkt.route_order != ROUTE_ORDER {
        bad.push("routeOrder must be operator, then oncall");
    }
    bad
}

/// Scrubs emails, RTMP/RTMPS stream keys, Authorization/Cookie headers, session/auth pairs,
/// phone numbers, bearer tokens, JWTs, prefixed API keys, query secrets, and long opaque runs.
/// Caps output to `max` Unicode scalar values (appending `"..."` when truncated).
pub fn scrub(text: &str, max: usize) -> String {
    let s = scrub_emails(text);
    let s = scrub_rtmp_stream_keys(&s);
    let s = scrub_cookie_headers(&s);
    let s = scrub_auth_headers(&s);
    let s = scrub_kv_pairs(&s);
    let s = scrub_phones(&s);
    let s = scrub_bearer(&s);
    let s = scrub_jwts(&s);
    let s = scrub_prefixed_tokens(&s);
    let s = scrub_query_secrets(&s);
    let s = scrub_opaque_runs(&s);
    truncate_chars(&s, max)
}

pub fn redact(text: &str, max: usize) -> String {
    let s = scrub_rtmp_stream_keys(text);
    let s = scrub_bearer(&s);
    let s = scrub_jwts(&s);
    let s = scrub_prefixed_tokens(&s);
    let s = scrub_query_secrets(&s);
    let s = scrub_opaque_runs(&s);
    truncate_chars(&s, max)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out = String::with_capacity(max.saturating_add(3));
    for ch in s.chars().take(max) {
        out.push(ch);
    }
    out.push_str("...");
    out
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut idx = 0;
    while idx + wb.len() <= hb.len() {
        if &hb[idx..idx + wb.len()] == wb {
            let before_ok = idx == 0 || !is_word_byte(hb[idx - 1]);
            let after_ok = idx + wb.len() == hb.len() || !is_word_byte(hb[idx + wb.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_prefixed_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn is_opaque_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'_' | b'-')
}

fn scrub_emails(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if is_email_local_byte(b[i]) {
            let start = i;
            while i < b.len() && is_email_local_byte(b[i]) {
                i += 1;
            }
            if i < b.len() && b[i] == b'@' {
                let mut j = i + 1;
                let mut dots = 0usize;
                let mut valid = true;
                while j < b.len() {
                    let seg_start = j;
                    while j < b.len() && is_email_domain_byte(b[j]) {
                        j += 1;
                    }
                    if j == seg_start {
                        valid = false;
                        break;
                    }
                    if j < b.len() && b[j] == b'.' {
                        dots += 1;
                        j += 1;
                    } else {
                        break;
                    }
                }
                // Trailing dot is sentence punctuation, not part of domain.
                if j > 0 && b[j - 1] == b'.' {
                    dots = dots.saturating_sub(1);
                    j -= 1;
                }
                if valid && dots >= 1 && j > i + 1 {
                    out.push_str(EMAIL_PLACEHOLDER);
                    i = j;
                    continue;
                }
            }
            if let Ok(seg) = std::str::from_utf8(&b[start..i]) {
                out.push_str(seg);
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Scrubs stream keys from `rtmp://host[:port]/app/<stream_key>` and `rtmps://...` URLs.
/// Preserves scheme, host, and first path segment (`/live/`), replaces remaining path key with `[redacted]`.
fn scrub_rtmp_stream_keys(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let scheme_len = if starts_with_ci(&b[i..], b"rtmps://") {
            Some(8)
        } else if starts_with_ci(&b[i..], b"rtmp://") {
            Some(7)
        } else {
            None
        };
        if let Some(slen) = scheme_len {
            let mut j = i + slen;
            // Walk authority (host:port)
            while j < b.len() && !matches!(b[j], b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b'>' | b';' | b',') {
                j += 1;
            }
            if j < b.len() && b[j] == b'/' {
                // Keep first path segment (app name, e.g. /live)
                j += 1;
                while j < b.len() && !matches!(b[j], b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b'>' | b';' | b',') {
                    j += 1;
                }
                if j < b.len() && b[j] == b'/' {
                    let prefix_end = j + 1;
                    let mut key_end = prefix_end;
                    while key_end < b.len() && !matches!(b[key_end], b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b'>' | b';' | b',') {
                        key_end += 1;
                    }
                    if let Ok(prefix) = std::str::from_utf8(&b[i..prefix_end]) {
                        out.push_str(prefix);
                    }
                    if key_end > prefix_end {
                        out.push_str(REDACTED);
                        i = key_end;
                        continue;
                    }
                    i = prefix_end;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_cookie_headers(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        let matched = if before_ok && starts_with_ci(&b[i..], b"set-cookie") {
            Some(10)
        } else if before_ok && starts_with_ci(&b[i..], b"cookie") {
            Some(6)
        } else {
            None
        };
        if let Some(mlen) = matched {
            let mut j = i + mlen;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len() && (b[j] == b':' || b[j] == b'=') {
                j += 1;
                while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                    j += 1;
                }
                if let Ok(prefix) = std::str::from_utf8(&b[i..j]) {
                    out.push_str(prefix);
                }
                let mut val_end = j;
                while val_end < b.len() && b[val_end] != b'\n' && b[val_end] != b'\r' {
                    val_end += 1;
                }
                if val_end > j {
                    out.push_str(REDACTED);
                }
                i = val_end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_auth_headers(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        if before_ok && starts_with_ci(&b[i..], b"authorization") {
            let mut j = i + 13;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len() && b[j] == b':' {
                j += 1;
                while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                    j += 1;
                }
                if let Ok(prefix) = std::str::from_utf8(&b[i..j]) {
                    out.push_str(prefix);
                }
                let mut val_end = j;
                while val_end < b.len() && !matches!(b[val_end], b'\n' | b'\r' | b';' | b',' | b'"' | b'\'') {
                    val_end += 1;
                }
                if val_end > j {
                    out.push_str(REDACTED);
                }
                i = val_end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_kv_pairs(input: &str) -> String {
    const PREFIXES: &[&[u8]] = &[b"session", b"csrf", b"auth", b"access", b"refresh", b"sid", b"jwt", b"stream_key", b"streamkey"];
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        let mut matched_len = None;
        if before_ok {
            for pfx in PREFIXES {
                if starts_with_ci(&b[i..], pfx) {
                    let mut j = i + pfx.len();
                    if !matches!(*pfx, b"sid" | b"jwt") {
                        while j < b.len() && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b'-')) {
                            j += 1;
                        }
                    }
                    let mut k = j;
                    while k < b.len() && (b[k] == b' ' || b[k] == b'\t') {
                        k += 1;
                    }
                    if k < b.len() && (b[k] == b'=' || b[k] == b':') {
                        k += 1;
                        while k < b.len() && (b[k] == b' ' || b[k] == b'\t') {
                            k += 1;
                        }
                        // Avoid turning `[redacted]` into anything else or eating empty separators.
                        if k < b.len() && !matches!(b[k], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b',' | b'"' | b'\'') {
                            matched_len = Some(k - i);
                            break;
                        }
                    }
                }
            }
        }
        if let Some(plen) = matched_len {
            let val_start = i + plen;
            let mut val_end = val_start;
            while val_end < b.len() && !matches!(b[val_end], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b',' | b'"' | b'\'') {
                val_end += 1;
            }
            if let Ok(prefix) = std::str::from_utf8(&b[i..val_start]) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED);
            i = val_end;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_phones(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            let mut j = i + 2;
            let mut last_digit = None;
            while j < b.len() && (b[j].is_ascii_digit() || matches!(b[j], b' ' | b'(' | b')' | b'-')) {
                if b[j].is_ascii_digit() {
                    last_digit = Some(j);
                }
                j += 1;
            }
            if let Some(end_idx) = last_digit
                && end_idx - (i + 1) >= 8
            {
                out.push_str(PHONE_PLACEHOLDER);
                i = end_idx + 1;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_bearer(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        if before_ok && starts_with_ci(&b[i..], b"bearer") {
            let mut j = i + 6;
            if j < b.len() && b[j].is_ascii_whitespace() {
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                let tok_start = j;
                while j < b.len() && is_token_byte(b[j]) {
                    j += 1;
                }
                if j - tok_start >= 6 {
                    out.push_str(REDACTED);
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_jwts(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        if before_ok && b[i..].starts_with(b"eyJ") {
            let mut j = i + 3;
            while j < b.len() && is_prefixed_body_byte(b[j]) {
                j += 1;
            }
            if j - (i + 3) >= 8 && j < b.len() && b[j] == b'.' {
                j += 1;
                let p2_start = j;
                while j < b.len() && is_prefixed_body_byte(b[j]) {
                    j += 1;
                }
                if j - p2_start >= 4 {
                    if j < b.len() && b[j] == b'.' {
                        j += 1;
                        while j < b.len() && is_prefixed_body_byte(b[j]) {
                            j += 1;
                        }
                    }
                    out.push_str(REDACTED);
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_prefixed_tokens(input: &str) -> String {
    const PREFIXES: &[&[u8]] = &[b"github_pat", b"ghp", b"gho", b"ghs", b"ghu", b"sk", b"pk", b"xoxa", b"xoxb", b"xoxp", b"xoxr", b"xoxs", b"AKIA", b"AIza"];
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        let before_ok = i == 0 || !is_word_byte(b[i - 1]);
        let mut matched_end = None;
        if before_ok {
            for pfx in PREFIXES {
                if b[i..].starts_with(pfx) {
                    let mut j = i + pfx.len();
                    while j < b.len() && is_prefixed_body_byte(b[j]) {
                        j += 1;
                    }
                    if j - (i + pfx.len()) >= 12 {
                        matched_end = Some(j);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched_end {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_query_secrets(input: &str) -> String {
    const KEYS: &[&[u8]] = &[b"token", b"key", b"secret", b"signature", b"sig", b"password", b"auth", b"code", b"session"];
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if matches!(b[i], b'?' | b'&' | b';' | b',' | b' ' | b'\t' | b'\r' | b'\n') {
            let mut matched_end = None;
            for key in KEYS {
                if starts_with_ci(&b[i + 1..], key) {
                    let mut j = i + 1 + key.len();
                    while j < b.len() && (b[j].is_ascii_lowercase() || b[j].is_ascii_uppercase() || b[j] == b'_') {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'=' {
                        j += 1;
                        let mut val_end = j;
                        while val_end < b.len() && !matches!(b[val_end], b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'') {
                            val_end += 1;
                        }
                        if val_end > j {
                            matched_end = Some((j, val_end));
                            break;
                        }
                    }
                }
            }
            if let Some((prefix_end, val_end)) = matched_end {
                if let Ok(prefix) = std::str::from_utf8(&b[i..prefix_end]) {
                    out.push_str(prefix);
                }
                out.push_str(REDACTED);
                i = val_end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_opaque_runs(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if is_opaque_byte(b[i]) {
            let start = i;
            while i < b.len() && is_opaque_byte(b[i]) {
                i += 1;
            }
            let body_len = i - start;
            let mut end = i;
            let mut eqs = 0usize;
            while end < b.len() && b[end] == b'=' && eqs < 2 {
                eqs += 1;
                end += 1;
            }
            if body_len >= 32 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
            if let Ok(seg) = std::str::from_utf8(&b[start..i]) {
                out.push_str(seg);
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn starts_with_ci(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    if haystack.len() < prefix_lower.len() {
        return false;
    }
    haystack[..prefix_lower.len()].iter().zip(prefix_lower.iter()).all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_stream_keys_bearer_prefixed_tokens_headers_emails_and_phones() {
        let rtmp = "push failed rtmp://ingest.example.test:1935/live/live_secret_stream_key_998877?token=abc123";
        let scrubbed_rtmp = scrub(rtmp, 200);
        assert!(!scrubbed_rtmp.contains("live_secret_stream_key_998877"));
        assert!(!scrubbed_rtmp.contains("abc123"));
        assert!(scrubbed_rtmp.contains("rtmp://ingest.example.test:1935/live/[redacted]"));
        assert_eq!(scrub(&scrubbed_rtmp, 200), scrubbed_rtmp);

        let auth = "Authorization: Bearer super_secret_token_value_12345";
        let scrubbed_auth = scrub(auth, 200);
        assert!(!scrubbed_auth.contains("super_secret_token_value_12345"));
        assert_eq!(scrub(&scrubbed_auth, 200), scrubbed_auth);

        let sk = "failed using sk-fake_value_987654";
        let scrubbed_sk = scrub(sk, 200);
        assert!(!scrubbed_sk.contains("sk-fake_value_987654"));
        assert!(scrubbed_sk.contains(REDACTED));

        let email = "contact ops@example.test or +1 555 000 0199 now";
        let scrubbed_email = scrub(email, 200);
        assert!(!scrubbed_email.contains("ops@example.test"));
        assert!(!scrubbed_email.contains("0199"));
        assert!(scrubbed_email.contains("[email]"));
        assert!(scrubbed_email.contains("[phone]"));
        assert_eq!(scrub(&scrubbed_email, 200), scrubbed_email);
    }

    #[test]
    fn builds_valid_packet_matching_schema_and_safety_rules() {
        let pkt = build_packet(&PacketInput {
            key: "prod:api:1000:down",
            at_ms: 1_765_396_800_000,
            env: PacketEnv::Dev,
            source: PacketSource::Watchdog,
            part: "prod:api",
            what: "503 (want 200)",
            why: Why::Http5xx,
            level: Level::Crit,
            impact: Impact { active_sessions: 2, active_users: 10, degraded_parts: 1 },
            release_sha: Some("abcdef1234567"),
            last_good_sha: Some("1234567abcdef"),
        });
        assert!(packet_problems(&pkt).is_empty());
        assert_eq!(pkt.severity, Severity::P0);
        assert_eq!(pkt.inspect_cmd, "ss -ltn");
        assert_eq!(pkt.owner_hint, Owner::Application);
        assert!(pkt.to_json_string().contains("\"schema\":\"siso-machine/incident-packet@1\""));
        let lines = pkt.summary_lines();
        assert!(lines[0].starts_with("INCIDENT P0 inc-"));
    }

    #[test]
    fn every_reason_suggests_a_read_only_command_and_owners_match_whole_words() {
        let pkt = build_packet(&PacketInput {
            key: "k1",
            at_ms: 1_765_396_800_000,
            env: PacketEnv::Live,
            source: PacketSource::Watchdog,
            part: "prod:api",
            what: "503 (want 200)",
            why: Why::Http5xx,
            level: Level::Crit,
            impact: Impact::default(),
            release_sha: Some("abcdef1234567"),
            last_good_sha: Some("1234567abcdef"),
        });
        assert_eq!(pkt.inspect_cmd, "ss -ltn");
        assert!(packet_problems(&pkt).is_empty());
        for why in [Why::HostUnreachable, Why::Disk80, Why::MemoryPressure, Why::OomKill, Why::SystemdFailed, Why::StampLate, Why::Flapping, Why::Unknown] {
            assert!(INSPECT_COMMANDS.contains(&inspect_cmd_of(why)));
        }
        // A packet carrying anything else is refused.
        let tampered = IncidentPacket { inspect_cmd: "systemctl restart app", ..pkt };
        assert_eq!(packet_problems(&tampered), vec!["inspectCmd is not a known read-only command"]);

        assert_eq!(owner_of("db:primary"), Owner::Data);
        assert_eq!(owner_of("edge:tls"), Owner::Network);
        assert_eq!(owner_of("host:mem"), Owner::Host);
        assert_eq!(owner_of("prod:api"), Owner::Application);
        assert_eq!(owner_of("payload"), Owner::Application); // "load" only counts as a whole word
    }
}

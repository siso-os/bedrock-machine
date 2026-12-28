//! Bounded-memory, three-pass streaming secret scrubber.
//!
//! Passes execute in order on each line (capped at [`MAX_LINE`] bytes):
//! 1. URL embedded credentials (`scheme://user:pass@host`) and sensitive query/fragment parameters.
//! 2. `Authorization` / `Proxy-Authorization` headers (`Bearer`, `Basic`, etc.) and standalone `Bearer` tokens.
//! 3. Structured secret key/value fields (JSON, logfmt, headers, `key=val`, `key: val`, `key(val)`).
//!
//! All passes operate directly on byte slices (`&[u8]`) so valid non-secret lines—including
//! arbitrary non-UTF-8 bytes and CRLF/LF line endings—are preserved byte-for-byte without
//! heap allocation during steady-state scrubbing.

use std::io::{self, BufRead, Write};

/// Hard per-line byte limit (64 KiB). Lines exceeding this limit are drained without
/// allocating and replaced with [`OVERSIZED_MARKER`].
pub const MAX_LINE: usize = 65_536;

/// Marker emitted when a line exceeds [`MAX_LINE`] bytes.
pub const OVERSIZED_MARKER: &[u8] = b"[oversized log line omitted]\n";

/// Replacement token substituted for redacted secret values.
pub const REDACTED: &[u8] = b"<redacted>";

const MAX_SCHEME_LEN: usize = 24;

#[derive(Clone, Copy)]
enum Pass {
    Url,
    Auth,
    Field,
}

/// Returns the byte length of a leading ASCII or Unicode whitespace sequence, or `0`.
#[inline]
fn space_len(s: &[u8]) -> usize {
    match s {
        [b' ' | 9..=13, ..] => 1,
        [0xc2, 0xa0, ..] => 2,
        [0xe1, 0x9a, 0x80, ..]
        | [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..]
        | [0xe2, 0x81, 0x9f, ..]
        | [0xe3, 0x80, 0x80, ..]
        | [0xef, 0xbb, 0xbf, ..] => 3,
        _ => 0,
    }
}

#[inline]
fn starts_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[inline]
fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

#[inline]
fn is_ident_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

#[inline]
fn is_scheme_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')
}

/// Matches `<scheme>://` at the start of `s`, returning the byte offset right after `://`.
fn match_scheme(s: &[u8]) -> Option<usize> {
    let first = *s.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let limit = s.len().min(MAX_SCHEME_LEN);
    let mut i = 1;
    while i < limit && is_scheme_cont(s[i]) {
        i += 1;
    }
    if s.get(i..i + 3) == Some(b"://") {
        Some(i + 3)
    } else {
        None
    }
}

/// Returns `true` if `ident` ends with `suffix` (ASCII case-insensitive) on a start,
/// `_`, `-`, or camelCase boundary.
fn ends_with_boundary(ident: &[u8], suffix: &[u8]) -> bool {
    if ident.len() < suffix.len() {
        return false;
    }
    let start = ident.len() - suffix.len();
    if !ident[start..].eq_ignore_ascii_case(suffix) {
        return false;
    }
    if start == 0 {
        return true;
    }
    let prev = ident[start - 1];
    prev == b'_' || prev == b'-' || (prev.is_ascii_lowercase() && ident[start].is_ascii_uppercase())
}

fn is_secret_field_name(ident: &[u8]) -> bool {
    const SUFFIXES: &[&[u8]] = &[
        b"password",
        b"passwd",
        b"passphrase",
        b"secret",
        b"token",
        b"api_key",
        b"api-key",
        b"apikey",
        b"stream_key",
        b"stream-key",
        b"streamkey",
        b"private_key",
        b"private-key",
        b"privatekey",
        b"secret_key",
        b"secret-key",
        b"secretkey",
        b"access_key",
        b"access-key",
        b"accesskey",
        b"signing_key",
        b"signing-key",
        b"signingkey",
        b"encryption_key",
        b"encryption-key",
        b"encryptionkey",
        b"master_key",
        b"master-key",
        b"masterkey",
        b"auth_key",
        b"auth-key",
        b"authkey",
        b"session_key",
        b"session-key",
        b"sessionkey",
        b"client_key",
        b"client-key",
        b"clientkey",
        b"credential",
        b"credentials",
    ];
    if SUFFIXES.iter().any(|s| ends_with_boundary(ident, s)) {
        return true;
    }
    const EXACT: &[&[u8]] = &[b"auth", b"pwd", b"streamid", b"stream_id", b"stream-id"];
    EXACT.iter().any(|e| ident.eq_ignore_ascii_case(e))
}

fn is_url_secret_param(param: &[u8]) -> bool {
    if is_secret_field_name(param) {
        return true;
    }
    if ends_with_boundary(param, b"signature") {
        return true;
    }
    const EXACT: &[&[u8]] = &[
        b"key",
        b"pass",
        b"sig",
        b"jwt",
        b"sid",
        b"sessionid",
        b"session_id",
        b"session-id",
        b"authorization",
    ];
    EXACT.iter().any(|e| param.eq_ignore_ascii_case(e))
}

#[inline]
fn is_url_delim(s: &[u8], i: usize, in_ipv6_bracket: bool) -> bool {
    let b = s[i];
    if b == b']' && in_ipv6_bracket {
        return false;
    }
    matches!(b, b'"' | b'\'' | b')' | b'>' | b']' | b'}' | b',' | b';') || space_len(&s[i..]) != 0
}

/// Scrubs URL userinfo (`scheme://user:pass@host`) and sensitive query/fragment parameters.
/// Returns `Some(consumed_bytes)` only if at least one secret was redacted; otherwise returns
/// `None` so non-secret URLs pass through untouched.
fn scrub_url(s: &[u8], prefix: usize, out: &mut Vec<u8>) -> Option<usize> {
    // 1. Scan authority (up to '/', '?', '#', or URL end), tracking IPv6 brackets and last '@'.
    let mut i = prefix;
    let mut in_bracket = false;
    let mut last_at: Option<usize> = None;
    while i < s.len() && !matches!(s[i], b'/' | b'?' | b'#') && !is_url_delim(s, i, in_bracket) {
        match s[i] {
            b'[' => in_bracket = true,
            b']' => in_bracket = false,
            b'@' if !in_bracket => last_at = Some(i),
            _ => {}
        }
        i += 1;
    }
    let auth_end = i;

    let redact_userinfo = match last_at {
        Some(at) if at > prefix && at + 1 < auth_end && &s[prefix..at] != REDACTED => Some(at),
        _ => None,
    };

    // 2. Scan remainder of URL (path, query, fragment) up to URL end.
    let mut query_start: Option<usize> = None;
    let mut frag_start: Option<usize> = None;
    while i < s.len() && !is_url_delim(s, i, false) {
        if s[i] == b'?' && query_start.is_none() && frag_start.is_none() {
            query_start = Some(i);
        } else if s[i] == b'#' && frag_start.is_none() {
            frag_start = Some(i);
        }
        i += 1;
    }
    let url_end = i;

    // 3. Check if any query or fragment parameter needs redaction.
    let query_slice = match (query_start, frag_start) {
        (Some(q), Some(f)) => Some(&s[q + 1..f]),
        (Some(q), None) => Some(&s[q + 1..url_end]),
        _ => None,
    };
    let frag_slice = frag_start.map(|f| &s[f + 1..url_end]);

    let has_secret_query = query_slice.is_some_and(has_secret_kv_params);
    let has_secret_frag = frag_slice.is_some_and(has_secret_kv_params);

    if redact_userinfo.is_none() && !has_secret_query && !has_secret_frag {
        return None;
    }

    // 4. Emit scrubbed URL.
    if let Some(at) = redact_userinfo {
        out.extend_from_slice(&s[..prefix]);
        out.extend_from_slice(REDACTED);
        out.extend_from_slice(&s[at..auth_end]);
    } else {
        out.extend_from_slice(&s[..auth_end]);
    }

    let path_end = query_start.or(frag_start).unwrap_or(url_end);
    out.extend_from_slice(&s[auth_end..path_end]);

    if let Some(q) = query_start {
        out.push(b'?');
        let q_end = frag_start.unwrap_or(url_end);
        write_scrubbed_params(&s[q + 1..q_end], out);
    }

    if let Some(f) = frag_start {
        out.push(b'#');
        if has_secret_frag {
            write_scrubbed_params(&s[f + 1..url_end], out);
        } else {
            out.extend_from_slice(&s[f + 1..url_end]);
        }
    }

    Some(url_end)
}

fn has_secret_kv_params(params: &[u8]) -> bool {
    for seg in params.split(|&b| b == b'&') {
        if let Some(eq) = seg.iter().position(|&b| b == b'=') {
            let key = &seg[..eq];
            let val = &seg[eq + 1..];
            if !val.is_empty() && val != REDACTED && is_url_secret_param(key) {
                return true;
            }
        }
    }
    false
}

fn write_scrubbed_params(params: &[u8], out: &mut Vec<u8>) {
    let mut first = true;
    for seg in params.split(|&b| b == b'&') {
        if !first {
            out.push(b'&');
        }
        first = false;
        if let Some(eq) = seg.iter().position(|&b| b == b'=') {
            let key = &seg[..eq];
            let val = &seg[eq + 1..];
            if !val.is_empty() && is_url_secret_param(key) {
                out.extend_from_slice(key);
                out.push(b'=');
                out.extend_from_slice(REDACTED);
                continue;
            }
        }
        out.extend_from_slice(seg);
    }
}

/// Scans a quoted string value starting just after the opening quote `q`.
/// Returns the index of the closing quote (or `s.len()` if unclosed).
fn scan_quoted_value(s: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            i += 2;
            continue;
        }
        if s[i] == quote {
            break;
        }
        i += 1;
    }
    i
}

/// Scans an unquoted scalar value starting at `start`.
fn scan_unquoted_value(s: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < s.len()
        && !matches!(s[i], b')' | b']' | b'}' | b'&' | b',' | b';' | b'\'' | b'"')
        && space_len(&s[i..]) == 0
    {
        i += 1;
    }
    i
}

fn match_auth_scheme(s: &[u8]) -> Option<usize> {
    const SCHEMES: &[&[u8]] = &[
        b"bearer", b"basic", b"token", b"apikey", b"api-key", b"bot", b"oauth", b"digest",
    ];
    for scheme in SCHEMES {
        if starts_ci(s, scheme)
            && s.get(scheme.len())
                .is_some_and(|&c| matches!(c, b' ' | b'\t'))
        {
            return Some(scheme.len());
        }
    }
    None
}

fn match_auth_header_name(s: &[u8]) -> Option<usize> {
    for name in [
        b"proxy-authorization".as_slice(),
        b"proxy_authorization".as_slice(),
        b"authorization".as_slice(),
    ] {
        if starts_ci(s, name) && !s.get(name.len()).is_some_and(|&c| is_word(c)) {
            return Some(name.len());
        }
    }
    None
}

fn scrub_auth_header(
    input: &[u8],
    offset: usize,
    name_len: usize,
    out: &mut Vec<u8>,
) -> Option<usize> {
    let s = &input[offset..];
    let mut i = name_len;
    let mut key_quoted = false;
    if offset > 0 {
        let prev = input[offset - 1];
        if matches!(prev, b'"' | b'\'') && s.get(i) == Some(&prev) {
            i += 1;
            key_quoted = true;
        }
    }
    let before_sp = i;
    while matches!(s.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    match s.get(i) {
        Some(b'=') => i += 1,
        Some(b':') if key_quoted || i == before_sp => i += 1,
        _ => return None,
    }
    while let n @ 1.. = space_len(&s[i..]) {
        i += n;
    }

    let val_quote = match s.get(i) {
        Some(&q @ (b'"' | b'\'')) => {
            i += 1;
            Some(q)
        }
        Some(b'{' | b'[') => return None,
        _ => None,
    };

    if let Some(scheme_len) = match_auth_scheme(&s[i..]) {
        i += scheme_len;
        while matches!(s.get(i), Some(b' ' | b'\t')) {
            i += 1;
        }
        // Handle optional inner quote when header value itself was unquoted (e.g. `Authorization: Bearer 'tok'`).
        let inner_quote = if val_quote.is_none() {
            match s.get(i) {
                Some(&q @ (b'"' | b'\'')) => {
                    i += 1;
                    Some(q)
                }
                _ => None,
            }
        } else {
            val_quote
        };
        let val_start = i;
        let val_end = match inner_quote {
            Some(q) => scan_quoted_value(s, val_start, q),
            None => scan_unquoted_value(s, val_start),
        };
        if val_end == val_start || &s[val_start..val_end] == REDACTED {
            return None;
        }
        out.extend_from_slice(&s[..val_start]);
        out.extend_from_slice(REDACTED);
        return Some(val_end);
    }

    // Raw Authorization value without an explicit scheme prefix.
    let val_start = i;
    let val_end = match val_quote {
        Some(q) => scan_quoted_value(s, val_start, q),
        None => scan_unquoted_value(s, val_start),
    };
    if val_end == val_start || &s[val_start..val_end] == REDACTED {
        return None;
    }
    let val = &s[val_start..val_end];
    if key_quoted && val_quote.is_none() && matches!(val, b"null" | b"true" | b"false") {
        return None;
    }
    out.extend_from_slice(&s[..val_start]);
    out.extend_from_slice(REDACTED);
    Some(val_end)
}

fn scrub_standalone_bearer(s: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    let mut i = 6; // "bearer".len()
    while matches!(s.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    if i == 6 {
        return None;
    }
    let quote = match s.get(i) {
        Some(&q @ (b'"' | b'\'')) => {
            i += 1;
            Some(q)
        }
        _ => None,
    };
    let val_start = i;
    let val_end = match quote {
        Some(q) => scan_quoted_value(s, val_start, q),
        None => scan_unquoted_value(s, val_start),
    };
    if val_end == val_start || &s[val_start..val_end] == REDACTED {
        return None;
    }
    out.extend_from_slice(&s[..val_start]);
    out.extend_from_slice(REDACTED);
    Some(val_end)
}

fn already_redacted_value(val: &[u8]) -> bool {
    if val == REDACTED {
        return true;
    }
    if let Some(scheme_len) = match_auth_scheme(val) {
        let mut i = scheme_len;
        while matches!(val.get(i), Some(b' ' | b'\t')) {
            i += 1;
        }
        if &val[i..] == REDACTED {
            return true;
        }
    }
    false
}

fn scrub_field(input: &[u8], offset: usize, ident_len: usize, out: &mut Vec<u8>) -> Option<usize> {
    let s = &input[offset..];
    let mut i = ident_len;
    let mut key_quoted = false;
    if offset > 0 {
        let prev = input[offset - 1];
        if matches!(prev, b'"' | b'\'') && s.get(i) == Some(&prev) {
            i += 1;
            key_quoted = true;
        }
    }
    let before_sp = i;
    while matches!(s.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    match s.get(i) {
        Some(b'=') => i += 1,
        Some(b':') if key_quoted || i == before_sp => i += 1,
        Some(b'(') if !key_quoted && i == before_sp => i += 1,
        _ => return None,
    }
    while let n @ 1.. = space_len(&s[i..]) {
        i += n;
    }

    let val_quote = match s.get(i) {
        Some(&q @ (b'"' | b'\'')) => {
            i += 1;
            Some(q)
        }
        Some(b'{' | b'[') => return None,
        _ => None,
    };

    let val_start = i;
    if val_quote.is_none() {
        if let Some(scheme_len) = match_auth_scheme(&s[val_start..]) {
            let mut cred = val_start + scheme_len;
            while matches!(s.get(cred), Some(b' ' | b'\t')) {
                cred += 1;
            }
            let cred_end = scan_unquoted_value(s, cred);
            if cred_end > cred {
                if &s[cred..cred_end] == REDACTED {
                    return None;
                }
                out.extend_from_slice(&s[..cred]);
                out.extend_from_slice(REDACTED);
                return Some(cred_end);
            }
        }
    }
    let val_end = match val_quote {
        Some(q) => scan_quoted_value(s, val_start, q),
        None => scan_unquoted_value(s, val_start),
    };
    if val_end == val_start {
        return None;
    }
    let val = &s[val_start..val_end];
    if already_redacted_value(val) {
        return None;
    }
    if key_quoted && val_quote.is_none() && matches!(val, b"null" | b"true" | b"false") {
        return None;
    }
    out.extend_from_slice(&s[..val_start]);
    out.extend_from_slice(REDACTED);
    Some(val_end)
}

#[inline(always)]
fn run_pass<'a>(input: &'a [u8], pass: Pass, out: &'a mut Vec<u8>) -> &'a [u8] {
    out.clear();
    let mut copied = 0;
    let mut i = 0;
    while i < input.len() {
        let s = &input[i..];
        match pass {
            Pass::Url => {
                if (i == 0 || !is_word(input[i - 1])) && s[0].is_ascii_alphabetic() {
                    if let Some(prefix) = match_scheme(s) {
                        let out_len_before = out.len();
                        out.extend_from_slice(&input[copied..i]);
                        if let Some(len) = scrub_url(s, prefix, out) {
                            i += len;
                            copied = i;
                            continue;
                        }
                        out.truncate(out_len_before);
                    }
                }
                i += 1;
            }
            Pass::Auth => {
                if i == 0 || !is_word(input[i - 1]) {
                    let first = s[0] | 32;
                    if matches!(first, b'a' | b'p') {
                        if let Some(name_len) = match_auth_header_name(s) {
                            let out_len_before = out.len();
                            out.extend_from_slice(&input[copied..i]);
                            if let Some(len) = scrub_auth_header(input, i, name_len, out) {
                                i += len;
                                copied = i;
                                continue;
                            }
                            out.truncate(out_len_before);
                        }
                    } else if first == b'b'
                        && starts_ci(s, b"bearer")
                        && !s.get(6).is_some_and(|&c| is_word(c))
                    {
                        let out_len_before = out.len();
                        out.extend_from_slice(&input[copied..i]);
                        if let Some(len) = scrub_standalone_bearer(s, out) {
                            i += len;
                            copied = i;
                            continue;
                        }
                        out.truncate(out_len_before);
                    }
                }
                i += 1;
            }
            Pass::Field => {
                if s[0].is_ascii_alphabetic() && (i == 0 || !is_word(input[i - 1])) {
                    let mut ident_len = 1;
                    while ident_len < s.len() && is_ident_cont(s[ident_len]) {
                        ident_len += 1;
                    }
                    let ident = &s[..ident_len];
                    if is_secret_field_name(ident) {
                        let out_len_before = out.len();
                        out.extend_from_slice(&input[copied..i]);
                        if let Some(len) = scrub_field(input, i, ident_len, out) {
                            i += len;
                            copied = i;
                            continue;
                        }
                        out.truncate(out_len_before);
                    }
                    i += ident_len;
                } else {
                    i += 1;
                }
            }
        }
    }
    if copied == 0 {
        return input;
    }
    out.extend_from_slice(&input[copied..]);
    out
}

/// Reusable three-pass line scrubber with pre-allocated scratch buffers.
///
/// Reuse a single `Scrubber` instance across lines in a stream to keep heap allocations
/// at zero in steady state for all lines up to [`MAX_LINE`] bytes.
pub struct Scrubber {
    urls: Vec<u8>,
    auth: Vec<u8>,
    fields: Vec<u8>,
}

impl Default for Scrubber {
    fn default() -> Self {
        Self::new()
    }
}

impl Scrubber {
    /// Creates a new `Scrubber` with fixed pre-allocated scratch buffers sized for
    /// worst-case expansion of any line up to [`MAX_LINE`] bytes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            urls: Vec::with_capacity(MAX_LINE * 3),
            auth: Vec::with_capacity(MAX_LINE * 4),
            fields: Vec::with_capacity(MAX_LINE * 4),
        }
    }

    /// Scrubs a single log line (without trailing `\n`) in three ordered passes.
    ///
    /// Preserves non-secret lines—including arbitrary non-UTF-8 byte sequences and
    /// trailing `\r`—byte-for-byte without allocating.
    pub fn scrub_line<'a>(&'a mut self, line: &'a [u8]) -> &'a [u8] {
        let after_urls = run_pass(line, Pass::Url, &mut self.urls);
        let after_auth = run_pass(after_urls, Pass::Auth, &mut self.auth);
        run_pass(after_auth, Pass::Field, &mut self.fields)
    }

    /// Convenience wrapper around [`Self::scrub_line`] for UTF-8 string slices.
    pub fn scrub_str<'a>(&'a mut self, line: &'a str) -> &'a [u8] {
        self.scrub_line(line.as_bytes())
    }

    /// Returns the current allocated capacities of the three internal scratch buffers.
    #[must_use]
    pub fn capacities(&self) -> (usize, usize, usize) {
        (
            self.urls.capacity(),
            self.auth.capacity(),
            self.fields.capacity(),
        )
    }
}

/// Streams lines from `input` to `output`, redacting secrets while bounding memory to [`MAX_LINE`].
///
/// - Lines up to [`MAX_LINE`] bytes before `\n` are scrubbed and written with their original
///   line terminator preserved (LF, CRLF, or EOF without trailing LF).
/// - Any line exceeding [`MAX_LINE`] bytes is drained cleanly through the next `\n` (or EOF)
///   without allocating and replaced by [`OVERSIZED_MARKER`].
/// - Arbitrary non-UTF-8 byte streams are handled safely without panicking.
pub fn scrub_stream(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut scrubber = Scrubber::new();
    let mut pending = Vec::with_capacity(MAX_LINE);
    let mut oversized = false;

    loop {
        let buf = match input.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        let eof = buf.is_empty();
        if eof && pending.is_empty() && !oversized {
            return output.flush();
        }
        let n = buf.iter().position(|&c| c == b'\n').unwrap_or(buf.len());
        if n > MAX_LINE - pending.len() {
            oversized = true;
            pending.clear();
        } else if !oversized {
            pending.extend_from_slice(&buf[..n]);
        }
        let complete = n < buf.len();
        let consumed = n + usize::from(complete);
        let drained = consumed == buf.len();
        input.consume(consumed);

        if complete || eof {
            if oversized {
                output.write_all(OVERSIZED_MARKER)?;
            } else {
                output.write_all(scrubber.scrub_line(&pending))?;
                if complete {
                    output.write_all(b"\n")?;
                }
            }
            pending.clear();
            oversized = false;
        }

        if drained {
            output.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_len_recognizes_ascii_and_unicode_whitespace() {
        assert_eq!(space_len(b" "), 1);
        assert_eq!(space_len(b"\t"), 1);
        assert_eq!(space_len(b"\r"), 1);
        assert_eq!(space_len("\u{00a0}x".as_bytes()), 2);
        assert_eq!(space_len("\u{3000}x".as_bytes()), 3);
        assert_eq!(space_len("\u{feff}x".as_bytes()), 3);
        assert_eq!(space_len(b"abc"), 0);
        assert_eq!(space_len(b""), 0);
    }

    #[test]
    fn match_scheme_validates_rfc3986_schemes() {
        assert_eq!(match_scheme(b"https://example.com"), Some(8));
        assert_eq!(match_scheme(b"mongodb+srv://host"), Some(14));
        assert_eq!(match_scheme(b"postgres://host"), Some(11));
        assert_eq!(match_scheme(b"1http://host"), None);
        assert_eq!(match_scheme(b"mailto:user@example.com"), None);
        assert_eq!(match_scheme(b"://missing"), None);
    }

    #[test]
    fn ends_with_boundary_handles_snake_kebab_camel_and_rejects_substrings() {
        assert!(ends_with_boundary(b"password", b"password"));
        assert!(ends_with_boundary(b"db_password", b"password"));
        assert!(ends_with_boundary(b"db-password", b"password"));
        assert!(ends_with_boundary(b"dbPassword", b"password"));
        assert!(ends_with_boundary(b"DB_PASSWORD", b"password"));
        assert!(!ends_with_boundary(b"notasecret", b"secret"));
        assert!(!ends_with_boundary(b"tokenizer", b"token"));
        assert!(!ends_with_boundary(b"monkey", b"key"));
    }

    #[test]
    fn secret_field_and_url_param_classifiers_separate_bare_key() {
        assert!(is_secret_field_name(b"password"));
        assert!(is_secret_field_name(b"api_key"));
        assert!(is_secret_field_name(b"X-Api-Key"));
        assert!(is_secret_field_name(b"streamKey"));
        assert!(is_secret_field_name(b"private_key"));
        assert!(!is_secret_field_name(b"key"));
        assert!(!is_secret_field_name(b"cache_key"));
        assert!(!is_secret_field_name(b"author"));

        assert!(is_url_secret_param(b"key"));
        assert!(is_url_secret_param(b"token"));
        assert!(is_url_secret_param(b"secret"));
        assert!(is_url_secret_param(b"X-Amz-Signature"));
        assert!(!is_url_secret_param(b"page"));
    }

    #[test]
    fn already_redacted_value_detects_plain_and_schemed_markers() {
        assert!(already_redacted_value(b"<redacted>"));
        assert!(already_redacted_value(b"Bearer <redacted>"));
        assert!(already_redacted_value(b"Basic\t<redacted>"));
        assert!(!already_redacted_value(b"Bearer real_token"));
        assert!(!already_redacted_value(b"secret"));
    }
}

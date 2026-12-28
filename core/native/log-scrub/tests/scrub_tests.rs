use siso_log_scrub::{scrub_stream, Scrubber, MAX_LINE, OVERSIZED_MARKER, REDACTED};
use std::io::{self, BufReader, Read, Write};
use std::process::{Command, Stdio};

fn scrub(input: &str) -> String {
    let mut scrubber = Scrubber::new();
    let out = scrubber.scrub_str(input);
    String::from_utf8(out.to_vec()).expect("UTF-8 input must produce valid UTF-8 output")
}

fn scrub_bytes_stream(bytes: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = Vec::new();
    scrub_stream(BufReader::with_capacity(chunk, bytes), &mut out)
        .expect("in-memory stream must succeed");
    out
}

// --- 1. Normal non-secret log lines (byte-for-byte preservation) ---

#[test]
fn empty_line_preserved() {
    assert_eq!(scrub(""), "");
}

#[test]
fn plain_status_line_preserved() {
    let line = "2026-12-28T10:00:00Z INFO server ready port=8080 workers=4";
    assert_eq!(scrub(line), line);
}

#[test]
fn non_secret_url_preserved_byte_for_byte() {
    let line = "GET https://api.example.com/v1/items?page=2&limit=50&sort=asc#results 200 OK";
    assert_eq!(scrub(line), line);
}

#[test]
fn basic_english_phrase_not_false_positive() {
    let line = "Basic health check passed in 3ms; basic auth module loaded";
    assert_eq!(scrub(line), line);
}

#[test]
fn non_secret_similar_field_names_preserved() {
    let line =
        "author=alice tokenizer=bpe token_count=420 cache_key=items/99 primary_key=7 monkey=1";
    assert_eq!(scrub(line), line);
}

#[test]
fn json_boolean_and_null_flags_preserved() {
    let line = r#"{"has_password": true, "require_token": false, "api_key": null, "secret": ""}"#;
    assert_eq!(scrub(line), line);
}

#[test]
fn mailto_and_git_scp_preserved() {
    let line = "owner:alice@example.com repo=git@github.com:org/project.git";
    assert_eq!(scrub(line), line);
}

// --- 2. URL embedded credentials & query/fragment tokens ---

#[test]
fn url_user_pass_redacted() {
    assert_eq!(
        scrub("connecting to https://alice:s3cr3t@api.example.com/v1/jobs"),
        "connecting to https://<redacted>@api.example.com/v1/jobs"
    );
}

#[test]
fn url_postgres_password_with_at_sign_redacted() {
    assert_eq!(
        scrub("dsn=postgres://admin:p@ssword@db.example.invalid:5432/app?sslmode=require"),
        "dsn=postgres://<redacted>@db.example.invalid:5432/app?sslmode=require"
    );
}

#[test]
fn url_redis_password_only_redacted() {
    assert_eq!(
        scrub("redis://:cachepass123@cache.example.invalid:6379/0"),
        "redis://<redacted>@cache.example.invalid:6379/0"
    );
}

#[test]
fn url_single_token_userinfo_redacted() {
    assert_eq!(
        scrub("git clone https://pat_sample_value@example.invalid/org/repo.git"),
        "git clone https://<redacted>@example.invalid/org/repo.git"
    );
}

#[test]
fn url_ipv6_host_with_creds_redacted() {
    assert_eq!(
        scrub("https://user:pass@[::1]:8443/health?token=tok123"),
        "https://<redacted>@[::1]:8443/health?token=<redacted>"
    );
}

#[test]
fn url_query_token_key_secret_redacted_preserving_other_params() {
    assert_eq!(
        scrub("GET https://api.example.com/v1?page=1&token=abc&key=def&secret=ghi&format=json"),
        "GET https://api.example.com/v1?page=1&token=<redacted>&key=<redacted>&secret=<redacted>&format=json"
    );
}

#[test]
fn url_cloud_signed_query_params_redacted() {
    assert_eq!(
        scrub("https://storage.example.invalid/obj?X-Amz-Algorithm=AWS4&X-Amz-Credential=cred123&X-Amz-Signature=sig456&X-Amz-Security-Token=st789"),
        "https://storage.example.invalid/obj?X-Amz-Algorithm=AWS4&X-Amz-Credential=<redacted>&X-Amz-Signature=<redacted>&X-Amz-Security-Token=<redacted>"
    );
}

#[test]
fn url_fragment_oauth_token_redacted() {
    assert_eq!(
        scrub(
            "redirect https://app.example.com/cb#access_token=tok_xyz&token_type=bearer&state=ok"
        ),
        "redirect https://app.example.com/cb#access_token=<redacted>&token_type=bearer&state=ok"
    );
}

#[test]
fn url_combined_creds_and_query_secrets() {
    assert_eq!(
        scrub("push rtmps://user:pw@ingest.example.invalid:443/live?stream_key=sk1&mode=low"),
        "push rtmps://<redacted>@ingest.example.invalid:443/live?stream_key=<redacted>&mode=low"
    );
}

#[test]
fn url_plus_scheme_mongodb_srv_redacted() {
    assert_eq!(
        scrub("mongodb+srv://appuser:dbpass@cluster.example.invalid/prod?retryWrites=true"),
        "mongodb+srv://<redacted>@cluster.example.invalid/prod?retryWrites=true"
    );
}

// --- 3. Authorization headers (Bearer / Basic / raw) ---

#[test]
fn authorization_bearer_header_redacted() {
    assert_eq!(
        scrub("Authorization: Bearer tok.sample.sig, X-Request-Id: req-42"),
        "Authorization: Bearer <redacted>, X-Request-Id: req-42"
    );
}

#[test]
fn authorization_basic_header_redacted() {
    assert_eq!(
        scrub("Authorization: Basic dXNlcjpwYXNz, Host: api.example.com"),
        "Authorization: Basic <redacted>, Host: api.example.com"
    );
}

#[test]
fn proxy_authorization_basic_redacted() {
    assert_eq!(
        scrub("Proxy-Authorization: Basic cHJveHk6c2VjcmV0"),
        "Proxy-Authorization: Basic <redacted>"
    );
}

#[test]
fn json_authorization_bearer_and_basic_redacted() {
    assert_eq!(
        scrub(
            r#"{"Authorization":"Bearer tok_123","Proxy-Authorization": "Basic b64val","ok":true}"#
        ),
        r#"{"Authorization":"Bearer <redacted>","Proxy-Authorization": "Basic <redacted>","ok":true}"#
    );
}

#[test]
fn authorization_raw_value_without_scheme_redacted() {
    assert_eq!(
        scrub("Authorization: raw_opaque_secret_val; next=1"),
        "Authorization: <redacted>; next=1"
    );
}

#[test]
fn standalone_bearer_variants_redacted() {
    assert_eq!(
        scrub("bearer tok_abc; next=1 BeArEr\t 'quoted_tok' Bearer \"double_tok\""),
        "bearer <redacted>; next=1 BeArEr\t '<redacted>' Bearer \"<redacted>\""
    );
}

#[test]
fn bearer_empty_and_no_space_untouched() {
    assert_eq!(scrub("Bearer '' Bearer=x"), "Bearer '' Bearer=x");
}

// --- 4. Structured secret key/value fields (JSON, logfmt, headers, flags, parens) ---

#[test]
fn kv_core_secret_fields_redacted() {
    assert_eq!(
        scrub("password=pw1 secret=sec2 token=tok3 api_key=ak4 stream_key=sk5 private_key=pk6"),
        "password=<redacted> secret=<redacted> token=<redacted> api_key=<redacted> stream_key=<redacted> private_key=<redacted>"
    );
}

#[test]
fn json_secret_fields_including_spaces_and_escaped_quotes() {
    let input = r#"{"user":"alice","password":"my secret \"phrase\"","api_key": "k_999","token":"t_1","nested":{"private_key":"pem_body"}}"#;
    let expected = r#"{"user":"alice","password":"<redacted>","api_key": "<redacted>","token":"<redacted>","nested":{"private_key":"<redacted>"}}"#;
    assert_eq!(scrub(input), expected);
}

#[test]
fn json_trailing_escaped_backslash_does_not_swallow_next_field() {
    let input = r#"{"password":"abc\\","status":"ok"}"#;
    let expected = r#"{"password":"<redacted>","status":"ok"}"#;
    assert_eq!(scrub(input), expected);
}

#[test]
fn kv_auth_field_with_basic_or_bearer_scheme_redacts_credential() {
    assert_eq!(
        scrub("auth=Basic dXNlcjpwYXNz, token=Bearer tok_xyz, ok=1"),
        "auth=Basic <redacted>, token=Bearer <redacted>, ok=1"
    );
}

#[test]
fn compound_snake_kebab_camel_secret_fields_redacted() {
    let input = "db_password=p1 X-API-Key: k2 clientSecret=\"s3\" aws_secret_access_key=k4 --api-key=k5 db.password=p6";
    let expected = "db_password=<redacted> X-API-Key: <redacted> clientSecret=\"<redacted>\" aws_secret_access_key=<redacted> --api-key=<redacted> db.password=<redacted>";
    assert_eq!(scrub(input), expected);
}

#[test]
fn parenthesized_and_colon_fields_redacted() {
    assert_eq!(
        scrub("streamKey(live_xyz) AUTH(\t\"cred\") token:   abc, ok=1"),
        "streamKey(<redacted>) AUTH(\t\"<redacted>\") token:   <redacted>, ok=1"
    );
}

#[test]
fn ini_spaces_around_equals_redacted() {
    assert_eq!(
        scrub("password = hunter_sample\n"),
        "password = <redacted>\n"
    );
}

#[test]
fn empty_field_values_untouched() {
    assert_eq!(
        scrub("password='' token=\"\" secret=, auth:)"),
        "password='' token=\"\" secret=, auth:)"
    );
}

// --- 5. Multi-pass overlap & idempotence ---

#[test]
fn multi_pass_overlap_leaves_zero_secret_bytes() {
    let line = "token=Bearer https://alice:pw99@api.example.com/v1?api_key=k1&secret=s2";
    let scrubbed = scrub(line);
    assert!(!scrubbed.contains("alice"));
    assert!(!scrubbed.contains("pw99"));
    assert!(!scrubbed.contains("k1"));
    assert!(!scrubbed.contains("s2"));
    assert!(scrubbed.contains("<redacted>"));
}

#[test]
fn scrubbing_is_idempotent() {
    let line = r#"Authorization: Bearer tok123 {"password":"p1","url":"https://u:p@example.com/?token=t1&ok=1"}"#;
    let mut s = Scrubber::new();
    let once = s.scrub_str(line).to_vec();
    let twice = s.scrub_line(&once).to_vec();
    assert_eq!(once, twice);
}

// --- 6. Line endings (LF / CRLF / unterminated EOF) & chunking ---

#[test]
fn crlf_and_lf_and_unterminated_eof_preserved() {
    let input = b"plain line\r\ntoken=abc\r\npassword=xyz\nlast line no newline";
    let expected = b"plain line\r\ntoken=<redacted>\r\npassword=<redacted>\nlast line no newline";
    for chunk in [1, 2, 3, 7, 16, 64, input.len()] {
        assert_eq!(scrub_bytes_stream(input, chunk), expected, "chunk={chunk}");
    }
}

#[test]
fn empty_stream_produces_empty_output() {
    assert_eq!(scrub_bytes_stream(b"", 1), b"");
    assert_eq!(scrub_bytes_stream(b"\n\r\n", 1), b"\n\r\n");
}

#[test]
fn partial_one_byte_chunks_match_full_read() {
    let input =
        b"https://u:p@example.com/x?key=k1\nAuthorization: Basic b64\r\n{\"secret\":\"shh\"}";
    let full = scrub_bytes_stream(input, 4096);
    for chunk in 1..=input.len() {
        assert_eq!(scrub_bytes_stream(input, chunk), full, "chunk={chunk}");
    }
}

// --- 7. Arbitrary non-UTF-8 binary garbage ---

#[test]
fn non_utf8_bytes_preserved_and_secrets_redacted_without_panic() {
    let non_secret = b"\xff\xfe\x00binary payload \x80\x81\xfe\xff\n";
    assert_eq!(scrub_bytes_stream(non_secret, 5), non_secret);

    let with_secret = b"\xff\xfepassword=topsecret \x80\x81\n";
    assert_eq!(
        scrub_bytes_stream(with_secret, 3),
        b"\xff\xfepassword=<redacted> \x80\x81\n"
    );

    let nul_in_secret = b"token=abc\x00def\n";
    assert_eq!(scrub_bytes_stream(nul_in_secret, 2), b"token=<redacted>\n");
}

// --- 8. 64 KiB line cap & 10 MiB oversized flood (constant memory) ---

#[test]
fn exact_max_line_boundary_accepted_and_plus_one_omitted() {
    let exact = vec![b'x'; MAX_LINE];
    let mut input = Vec::new();
    input.extend_from_slice(&exact);
    input.push(b'\n');
    input.extend_from_slice(&exact);
    input.push(b'y');
    input.push(b'\n');
    input.extend_from_slice(b"password=recovered\n");

    let mut expected = Vec::new();
    expected.extend_from_slice(&exact);
    expected.push(b'\n');
    expected.extend_from_slice(OVERSIZED_MARKER);
    expected.extend_from_slice(b"password=<redacted>\n");

    assert_eq!(scrub_bytes_stream(&input, 4096), expected);
    assert_eq!(scrub_bytes_stream(&input, 13), expected);
}

#[test]
fn oversized_unterminated_line_at_eof_emits_marker() {
    let over = vec![b'a'; MAX_LINE + 1];
    assert_eq!(scrub_bytes_stream(&over, 1024), OVERSIZED_MARKER);
}

struct FloodReader {
    remaining_flood: usize,
    tail: &'static [u8],
    tail_pos: usize,
}

impl Read for FloodReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining_flood > 0 {
            let n = buf.len().min(self.remaining_flood);
            buf[..n].fill(b'A');
            self.remaining_flood -= n;
            return Ok(n);
        }
        if self.tail_pos < self.tail.len() {
            let n = buf.len().min(self.tail.len() - self.tail_pos);
            buf[..n].copy_from_slice(&self.tail[self.tail_pos..self.tail_pos + n]);
            self.tail_pos += n;
            return Ok(n);
        }
        Ok(0)
    }
}

#[test]
fn ten_mib_single_line_flood_drains_cleanly_without_oom() {
    let reader = FloodReader {
        remaining_flood: 10 * 1024 * 1024,
        tail: b"\nstatus=ok token=after_flood\n",
        tail_pos: 0,
    };
    let mut out = Vec::new();
    scrub_stream(BufReader::with_capacity(8192, reader), &mut out)
        .expect("10 MiB flood must drain cleanly");

    let mut expected = Vec::new();
    expected.extend_from_slice(OVERSIZED_MARKER);
    expected.extend_from_slice(b"status=ok token=<redacted>\n");
    assert_eq!(out, expected);
}

#[test]
fn dense_worst_case_expansion_does_not_reallocate_scrubber_buffers() {
    let mut scrubber = Scrubber::new();
    let initial_caps = scrubber.capacities();

    // Worst-case URL query expansion: "a://h?" + "&key=x" repeated to MAX_LINE.
    let mut dense_url = String::from("a://h?key=x");
    while dense_url.len() + 6 <= MAX_LINE {
        dense_url.push_str("&key=x");
    }
    let out_url = scrubber.scrub_str(&dense_url);
    assert!(out_url.windows(REDACTED.len()).any(|w| w == REDACTED));

    // Worst-case field expansion: "auth=x," repeated to MAX_LINE.
    let dense_fields = "auth=x,".repeat(MAX_LINE / 7);
    let out_fields = scrubber.scrub_str(&dense_fields);
    assert_eq!(
        out_fields,
        "auth=<redacted>,".repeat(MAX_LINE / 7).as_bytes()
    );

    // Worst-case bearer expansion: "bearer x," repeated to MAX_LINE.
    let dense_bearer = "bearer x,".repeat(MAX_LINE / 9);
    let out_bearer = scrubber.scrub_str(&dense_bearer);
    assert_eq!(
        out_bearer,
        "bearer <redacted>,".repeat(MAX_LINE / 9).as_bytes()
    );

    assert_eq!(
        scrubber.capacities(),
        initial_caps,
        "scrubber scratch buffers must never reallocate for lines <= MAX_LINE"
    );
}

// --- 9. EINTR resilience ---

struct InterruptedOnceReader<'a> {
    data: &'a [u8],
    pos: usize,
    interrupted: bool,
}

impl Read for InterruptedOnceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn eintr_from_reader_is_retried_cleanly() {
    let reader = InterruptedOnceReader {
        data: b"secret=retry_ok\n",
        pos: 0,
        interrupted: false,
    };
    let mut out = Vec::new();
    scrub_stream(BufReader::new(reader), &mut out).expect("EINTR must be retried");
    assert_eq!(out, b"secret=<redacted>\n");
}

// --- 10. Binary CLI end-to-end tests ---

#[test]
fn cli_binary_scrubs_stdin_to_stdout() {
    let bin = env!("CARGO_BIN_EXE_siso-log-scrub");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn siso-log-scrub");

    {
        let mut stdin = child.stdin.take().expect("stdin handle");
        stdin
            .write_all(
                b"ok line\nhttps://u:p@example.com/?token=t1\nAuthorization: Bearer b1\n{\"password\":\"p1\"}\n",
            )
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait for child");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        b"ok line\nhttps://<redacted>@example.com/?token=<redacted>\nAuthorization: Bearer <redacted>\n{\"password\":\"<redacted>\"}\n"
    );
}

#[test]
fn cli_binary_rejects_unknown_flags() {
    let bin = env!("CARGO_BIN_EXE_siso-log-scrub");
    let output = Command::new(bin)
        .arg("--bogus-flag")
        .output()
        .expect("run siso-log-scrub");
    assert_eq!(output.status.code(), Some(2));
    assert!(!output.stderr.is_empty());
}

#[test]
fn cli_binary_help_and_version_succeed() {
    let bin = env!("CARGO_BIN_EXE_siso-log-scrub");
    for flag in ["--help", "--version"] {
        let output = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run siso-log-scrub");
        assert!(output.status.success(), "flag={flag}");
        assert!(!output.stdout.is_empty(), "flag={flag}");
    }
}

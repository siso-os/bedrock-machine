//! CLI entry point for `siso-log-scrub`: bounded-memory stdin-to-stdout log secret scrubber.

use siso_log_scrub::scrub_stream;
use std::env;
use std::ffi::OsStr;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: siso-log-scrub [--scrub-stdin | --help | --version]\n\
\n\
Reads log lines from stdin, redacts embedded URL credentials, query tokens,\n\
Authorization headers, and structured secret fields, and writes scrubbed lines\n\
to stdout with a hard 64 KiB per-line memory bound.\n";

fn write_notice(mut out: impl Write, msg: &str) {
    let _ = out.write_all(msg.as_bytes());
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [arg] if arg == OsStr::new("--scrub-stdin") || arg == OsStr::new("-") => {}
        [arg] if arg == OsStr::new("--help") || arg == OsStr::new("-h") => {
            write_notice(io::stdout().lock(), USAGE);
            return ExitCode::SUCCESS;
        }
        [arg] if arg == OsStr::new("--version") || arg == OsStr::new("-V") => {
            let line = format!("siso-log-scrub {}\n", env!("CARGO_PKG_VERSION"));
            write_notice(io::stdout().lock(), &line);
            return ExitCode::SUCCESS;
        }
        _ => {
            write_notice(io::stderr().lock(), USAGE);
            return ExitCode::from(2);
        }
    }

    let result = scrub_stream(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            let msg = format!("siso-log-scrub: {}\n", e.kind());
            write_notice(io::stderr().lock(), &msg);
            ExitCode::FAILURE
        }
    }
}

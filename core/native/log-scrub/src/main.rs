//! CLI entry point for `siso-log-scrub`: scrubs stdin to stdout, or supervises a service and
//! scrubs what it logs.

#![forbid(unsafe_code)]

use siso_log_scrub::scrub_stream;
use siso_log_scrub::supervise::{self, Policy};
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: siso-log-scrub [--scrub-stdin | --help | --version]\n\
       \x20      siso-log-scrub supervise [options] -- command [args...]\n\
\n\
Reads log lines from stdin, redacts embedded URL credentials, query tokens,\n\
Authorization headers, and structured secret fields, and writes scrubbed lines\n\
to stdout with a hard 64 KiB per-line memory bound.\n\
\n\
supervise runs the command, scrubs its stdout and stderr separately, and starts\n\
it again after a failure. It ends with the command's own exit code (128 plus the\n\
signal number after a signal, 74 when its output could not be written).\n\
\n\
  --max-restarts N    restarts allowed inside the window (default 3)\n\
  --window-ms N       length of that rolling window (default 60000)\n\
  --min-uptime-ms N   never restart a command that ended sooner (default 5000)\n\
  --delay-ms N        pause before a restart (default 200)\n\
  --grace-ms N        time between SIGTERM and SIGKILL on shutdown (default 10000)\n";

fn write_notice(mut out: impl Write, msg: &str) {
    let _ = out.write_all(msg.as_bytes());
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [mode, ..] if mode == "supervise" || mode == supervise::WORKER_ARG => {}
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

    if let Some((mode, rest)) = args.split_first() {
        let internal = mode == supervise::WORKER_ARG;
        if internal || mode == "supervise" {
            return supervised(internal, rest);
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

fn supervised(internal: bool, args: &[OsString]) -> ExitCode {
    let Some((policy, command)) = Policy::parse(args) else {
        write_notice(io::stderr().lock(), USAGE);
        return ExitCode::from(2);
    };
    let result = if internal {
        supervise::worker(command, policy)
    } else {
        supervise::front(args)
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // The kind only: a command line may hold a secret.
            let msg = format!("siso-log-scrub: cannot run the command: {}\n", e.kind());
            write_notice(io::stderr().lock(), &msg);
            ExitCode::FAILURE
        }
    }
}

//! Runs one service, scrubs its stdout and stderr, and restarts it a bounded number of times.
//!
//! Safe `std` has no signal handlers, so this uses two processes instead of one with a handler:
//!
//! - The *front* is the process the service manager sees. It starts the worker and waits for it.
//! - The *worker* owns the service, scrubs both pipes and decides about restarts. Its stdin is a
//!   pipe that only the front holds open.
//!
//! When the front ends for any reason (Ctrl-C, `SIGTERM`, even `SIGKILL`) the kernel closes that
//! pipe. The worker then asks the service to stop with `SIGTERM`, keeps scrubbing its last lines,
//! and kills it only after the grace period. The service is therefore not left running alone.

use crate::scrub::scrub_stream;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

/// First argument that starts the internal worker. Not part of the public command line.
pub const WORKER_ARG: &str = "supervise-worker";

/// Exit code when scrubbed output could not be written (`EX_IOERR`). The service is killed, because
/// its log would otherwise be lost without anyone knowing.
pub const OUTPUT_LOST: u8 = 74;

/// How often to look for an ended service while a pipe is still open. An exit normally closes both
/// pipes, which wakes the worker at once; this covers a grandchild that holds one open.
const IDLE_POLL: Duration = Duration::from_millis(500);
const EXIT_POLL: Duration = Duration::from_millis(5);

/// When to restart, and how long to wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// A service that ends sooner than this is broken, not unlucky, and is not restarted.
    pub min_uptime: Duration,
    /// Restarts allowed inside `window`.
    pub max_restarts: usize,
    /// Rolling window that restarts are counted in.
    pub window: Duration,
    /// Pause before a restart.
    pub delay: Duration,
    /// Time between the request to stop and the kill.
    pub grace: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_uptime: Duration::from_secs(5),
            max_restarts: 3,
            window: Duration::from_secs(60),
            delay: Duration::from_millis(200),
            grace: Duration::from_secs(10),
        }
    }
}

impl Policy {
    /// Parses `[options] -- command [args...]`. Returns `None` on any unknown or malformed option.
    #[must_use]
    pub fn parse(args: &[OsString]) -> Option<(Self, &[OsString])> {
        let mut policy = Self::default();
        let mut rest = args;
        while let Some((flag, tail)) = rest.split_first() {
            if flag == "--" {
                return tail
                    .first()
                    .filter(|program| !program.is_empty())
                    .map(|_| (policy, tail));
            }
            let (value, next) = tail.split_first()?;
            let value = value.to_str()?.parse::<u64>().ok()?;
            match flag.to_str()? {
                "--min-uptime-ms" => policy.min_uptime = Duration::from_millis(value),
                "--max-restarts" => policy.max_restarts = value.try_into().ok()?,
                "--window-ms" => policy.window = Duration::from_millis(value),
                "--delay-ms" => policy.delay = Duration::from_millis(value),
                "--grace-ms" => policy.grace = Duration::from_millis(value),
                _ => return None,
            }
            rest = next;
        }
        None
    }

    /// Decides whether a service that failed at `exit` may start again, and records it if so.
    fn may_restart(&self, past: &mut VecDeque<Instant>, start: Instant, exit: Instant) -> bool {
        while past
            .front()
            .is_some_and(|&t| exit.duration_since(t) >= self.window)
        {
            past.pop_front();
        }
        if exit.duration_since(start) < self.min_uptime || past.len() >= self.max_restarts {
            return false;
        }
        past.push_back(exit);
        true
    }
}

enum Event {
    /// The front has ended: stop the service.
    Stop,
    /// One pipe of the service reached its end.
    Closed,
    /// Scrubbed output could not be written, or the service's output could not be read.
    Broken,
}

/// Starts the worker with the original arguments and waits for it. Returns its exit code.
pub fn front(args: &[OsString]) -> io::Result<u8> {
    let mut worker = Command::new(std::env::current_exe()?)
        .arg(WORKER_ARG)
        .args(args)
        .stdin(Stdio::piped())
        // A Ctrl-C reaches the whole foreground group. The worker must outlive it to scrub the end.
        .process_group(0)
        .spawn()?;
    // `wait` closes the child's stdin first, which would tell the worker to stop at once. Keep it.
    let lifeline = worker.stdin.take();
    let status = worker.wait()?;
    drop(lifeline);
    Ok(exit_code(status))
}

/// Supervises `command` until it succeeds, may not restart, or the front ends.
pub fn worker(command: &[OsString], policy: Policy) -> io::Result<u8> {
    let Some((program, args)) = command.split_first() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let (events, inbox) = channel();
    let lifeline = events.clone();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = lifeline.send(Event::Stop);
    });

    let mut past = VecDeque::new();
    loop {
        let start = Instant::now();
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut open = 0;
        if let Some(pipe) = child.stdout.take() {
            pump(pipe, || io::stdout().lock(), events.clone());
            open += 1;
        }
        if let Some(pipe) = child.stderr.take() {
            pump(pipe, || io::stderr().lock(), events.clone());
            open += 1;
        }

        let ended = watch(&mut child, &inbox, open, policy.grace)?;
        if ended.broken {
            // No message: the other pipe's thread may still hold the lock on stderr.
            return Ok(OUTPUT_LOST);
        }
        // A signal is a decision by a person or the kernel, so it is final, like success.
        if ended.stopping
            || ended.status.success()
            || ended.status.code().is_none()
            || !policy.may_restart(&mut past, start, ended.at)
        {
            return Ok(exit_code(ended.status));
        }
        writeln!(
            io::stderr(),
            "siso-log-scrub: service ended with status {}, restart {} of {}",
            exit_code(ended.status),
            past.len(),
            policy.max_restarts
        )?;
        if let Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) =
            inbox.recv_timeout(policy.delay)
        {
            return Ok(exit_code(ended.status));
        }
    }
}

struct Ended {
    status: ExitStatus,
    at: Instant,
    stopping: bool,
    broken: bool,
}

/// Waits until the service has ended and its pipes are drained.
fn watch(
    child: &mut Child,
    inbox: &Receiver<Event>,
    mut open: usize,
    grace: Duration,
) -> io::Result<Ended> {
    let mut stopping = false;
    let mut broken = false;
    let mut deadline: Option<Instant> = None;
    let mut ended: Option<(ExitStatus, Instant)> = None;
    loop {
        if ended.is_none() {
            ended = child.try_wait()?.map(|status| (status, Instant::now()));
        }
        if let Some((status, at)) = ended {
            // After a stop, a grandchild that keeps a pipe open must not hold up the shutdown.
            let give_up = deadline.is_some_and(|d| Instant::now() >= d);
            if open == 0 || broken || give_up {
                return Ok(Ended {
                    status,
                    at,
                    stopping,
                    broken,
                });
            }
        } else if deadline.is_some_and(|d| Instant::now() >= d) {
            child.kill()?;
        }

        let mut pause = if open == 0 || broken {
            EXIT_POLL
        } else {
            IDLE_POLL
        };
        if let Some(d) = deadline {
            pause = pause.min(d.saturating_duration_since(Instant::now()).max(EXIT_POLL));
        }
        match inbox.recv_timeout(pause) {
            Ok(Event::Stop) if !stopping => {
                stopping = true;
                deadline = Some(Instant::now() + grace);
                if ended.is_none() {
                    ask_to_stop(child)?;
                }
            }
            Ok(Event::Closed) => open -= 1,
            Ok(Event::Broken) => {
                broken = true;
                if ended.is_none() {
                    child.kill()?;
                }
            }
            Ok(Event::Stop) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::Other.into()),
        }
    }
}

/// Sends `SIGTERM`. Safe `std` can only send `SIGKILL`, and every Unix shell has `kill` built in.
///
/// Only the thread that reaps the service calls this, and only before it has reaped it, so the
/// process id cannot have been given to another process.
fn ask_to_stop(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    let asked = Command::new("/bin/sh")
        .args(["-c", "kill -s TERM \"$1\"", "sh"])
        .arg(child.id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match asked {
        Ok(status) if status.success() => Ok(()),
        _ => child.kill(),
    }
}

/// Scrubs one pipe on its own thread. The output is locked on that thread, once per run.
fn pump<R, W, F>(input: R, output: F, events: Sender<Event>)
where
    R: Read + Send + 'static,
    W: Write,
    F: FnOnce() -> W + Send + 'static,
{
    thread::spawn(move || {
        let result = scrub_stream(BufReader::new(input), BufWriter::new(output()));
        let _ = events.send(match result {
            Ok(()) => Event::Closed,
            Err(_) => Event::Broken,
        });
    });
}

/// The code a shell would report: the exit code, or 128 plus the signal number.
fn exit_code(status: ExitStatus) -> u8 {
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn budget_refills_exactly_when_the_window_has_passed() {
        let policy = Policy {
            max_restarts: 1,
            ..Policy::default()
        };
        let mut past = VecDeque::new();
        let start = Instant::now();
        let exit = start + policy.min_uptime;
        assert!(policy.may_restart(&mut past, start, exit));
        assert!(!policy.may_restart(&mut past, start, exit + policy.min_uptime));
        assert!(policy.may_restart(&mut past, start, exit + policy.window));
        assert_eq!(past.len(), 1);
    }

    #[test]
    fn a_service_that_ends_too_soon_uses_no_budget() {
        let policy = Policy::default();
        let mut past = VecDeque::new();
        let start = Instant::now();
        let early = start + policy.min_uptime - Duration::from_millis(1);
        assert!(!policy.may_restart(&mut past, start, early));
        assert!(past.is_empty());
    }

    #[test]
    fn parses_every_option_and_refuses_the_rest() {
        let line = args(&[
            "--min-uptime-ms",
            "1",
            "--max-restarts",
            "2",
            "--window-ms",
            "3",
            "--delay-ms",
            "4",
            "--grace-ms",
            "5",
            "--",
            "app",
            "--delay-ms",
        ]);
        let expected = Policy {
            min_uptime: Duration::from_millis(1),
            max_restarts: 2,
            window: Duration::from_millis(3),
            delay: Duration::from_millis(4),
            grace: Duration::from_millis(5),
        };
        assert_eq!(Policy::parse(&line), Some((expected, &line[11..])));
        for bad in [
            &["app"][..],
            &["--"],
            &["--", ""],
            &["--delay-ms", "--", "app"],
            &["--delay-ms", "-1", "--", "app"],
            &["--unknown", "1", "--", "app"],
        ] {
            assert_eq!(Policy::parse(&args(bad)), None, "{bad:?}");
        }
    }
}

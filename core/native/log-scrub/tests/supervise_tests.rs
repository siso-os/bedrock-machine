//! Runs the real binary in front of real shell services: redaction, restarts and shutdown.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_siso-log-scrub");
/// Long enough for a busy build machine. No test waits this long unless something is wrong.
const PATIENCE: Duration = Duration::from_secs(60);

fn supervise(options: &[&str], script: &str) -> Child {
    Command::new(BIN)
        .arg("supervise")
        .args(options)
        .args(["--", "/bin/sh", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn finish(mut process: Child) -> Output {
    let deadline = Instant::now() + PATIENCE;
    while process.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            process.kill().unwrap();
            panic!("supervisor did not exit");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    process.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Sends a signal to the supervisor only, the way a service manager with one main process does.
fn signal(process: &Child, name: &str) {
    let sent = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$1\" \"$2\"", "sh", name])
        .arg(process.id().to_string())
        .status();
    assert!(sent.unwrap().success());
}

#[test]
fn redacts_both_pipes_across_split_writes_and_keeps_the_exit_code() {
    let output = finish(supervise(
        &[],
        r#"
        if read -r line; then exit 11; fi
        printf 'db postgres://app:hun'
        printf 'api_k' >&2
        sleep 0.05
        printf 'ter2@db.test/app Authorization: Bearer abc.def\n'
        printf 'ey=planted-value\n' >&2
        exit 7
    "#,
    ));
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        text(&output.stdout),
        "db postgres://<redacted>@db.test/app Authorization: Bearer <redacted>\n"
    );
    assert_eq!(text(&output.stderr), "api_key=<redacted>\n");
}

#[test]
fn a_failing_service_restarts_only_up_to_its_budget() {
    let output = finish(supervise(
        &[
            "--min-uptime-ms",
            "0",
            "--max-restarts",
            "2",
            "--delay-ms",
            "10",
        ],
        "echo token=planted-value; exit 17",
    ));
    assert_eq!(output.status.code(), Some(17));
    assert_eq!(text(&output.stdout), "token=<redacted>\n".repeat(3));
    assert_eq!(
        text(&output.stderr),
        "siso-log-scrub: service ended with status 17, restart 1 of 2\n\
         siso-log-scrub: service ended with status 17, restart 2 of 2\n"
    );
}

#[test]
fn a_service_that_fails_at_once_is_not_restarted() {
    let output = finish(supervise(
        &["--min-uptime-ms", "600000"],
        "echo once; exit 9",
    ));
    assert_eq!(output.status.code(), Some(9));
    assert_eq!(text(&output.stdout), "once\n");
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn success_a_signal_and_an_empty_budget_are_final() {
    for (script, budget, expected) in [
        ("exit 0", "3", 0),
        ("kill -TERM $$", "3", 128 + 15),
        ("exit 3", "0", 3),
    ] {
        let options = ["--min-uptime-ms", "0", "--max-restarts", budget];
        let output = finish(supervise(&options, script));
        assert_eq!(output.status.code(), Some(expected), "{script}");
        assert_eq!(text(&output.stderr), "", "{script}");
    }
}

/// Even a supervisor that is killed outright leaves no service behind, and its last lines are scrubbed.
#[test]
fn the_service_stops_and_its_last_lines_are_scrubbed_when_the_supervisor_is_killed() {
    for name in ["TERM", "INT", "KILL"] {
        let mut process = supervise(
            &["--min-uptime-ms", "0"],
            "trap 'echo bye password=planted-value; exit 0' TERM; echo ready; while :; do sleep 0.05; done",
        );
        let mut out = BufReader::new(process.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");

        signal(&process, name);
        // End of file means that every process that could write has ended, the service included.
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "bye password=<redacted>\n", "{name}");
        assert!(finish(process).status.code().is_none(), "{name}");
    }
}

#[test]
fn a_service_that_ignores_the_request_is_killed_after_the_grace_period() {
    let mut process = supervise(
        &["--grace-ms", "300"],
        "trap '' TERM; echo ready; while :; do sleep 0.05; done",
    );
    let mut out = BufReader::new(process.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let asked = Instant::now();
    signal(&process, "TERM");
    let mut rest = Vec::new();
    out.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    assert!(asked.elapsed() >= Duration::from_millis(300));
    finish(process);
}

#[test]
fn a_shutdown_during_the_pause_does_not_restart() {
    let mut process = supervise(
        &["--min-uptime-ms", "0", "--delay-ms", "600000"],
        "echo once; exit 12",
    );
    let mut err = BufReader::new(process.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    assert!(line.contains("restart 1 of 3"), "{line}");
    signal(&process, "TERM");
    assert_eq!(text(&finish(process).stdout), "once\n");
}

#[test]
fn a_reader_that_goes_away_stops_the_service() {
    let mut process = supervise(&[], "while echo line; do sleep 0.01; done; sleep 600");
    drop(process.stdout.take());
    assert_eq!(finish(process).status.code(), Some(74));
}

#[test]
fn flooded_pipes_drain_together_with_a_bounded_line() {
    let output = finish(supervise(
        &[],
        r#"
        (head -c 1048576 /dev/zero; printf '\ntoken=x\n') &
        (head -c 1048576 /dev/zero; printf '\nBearer planted-value') >&2
        wait
    "#,
    ));
    assert!(output.status.success());
    let marker = "[oversized log line omitted]\n";
    assert_eq!(text(&output.stdout), format!("{marker}token=<redacted>\n"));
    assert_eq!(text(&output.stderr), format!("{marker}Bearer <redacted>"));
}

#[test]
fn bad_command_lines_fail_without_echoing_an_argument() {
    for (args, code) in [
        (&["supervise"][..], 2),
        (&["supervise", "--"], 2),
        (&["supervise", "--delay-ms", "planted", "--", "app"], 2),
        (&["supervise", "--", "/no/such/program", "planted"], 1),
    ] {
        let output = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert!(!text(&output.stderr).contains("planted"), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}

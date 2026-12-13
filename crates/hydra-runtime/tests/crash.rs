//! Phase 5 crash tests (PRD §5.4, T14-T17): REAL process termination.
//!
//! T14/T15 spawn the `hydra-crash-harness` child (same package, so
//! `CARGO_BIN_EXE_hydra-crash-harness` resolves), which runs the real
//! EventStore + Executor + mock ledger. `HYDRA_FAILPOINT=after_side_effect`
//! makes the child SIGKILL itself after the mock's ledger append is
//! fsynced but before the executor commits `result_recorded` \u2014 the
//! exact crash window §4.9 exists for. A second child process then
//! runs startup recovery (`recover_orphans`, the same call daemon
//! `bootstrap` makes) and the assertions run against the reopened
//! store and the ledger file.
//!
//! The whole file is gated on the `failpoints` feature (the gate
//! command is `cargo test --all-features`, PRD §7).
#![cfg(feature = "failpoints")]

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hydra-crash-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

struct HarnessOut {
    status: std::process::ExitStatus,
    stdout: String,
}

/// Spawn the harness, optionally armed with a failpoint. Waits for
/// exit with a hard deadline so a hung child fails the test fast
/// instead of hanging CI.
fn run_harness(
    dir: &Path,
    mode: &str,
    run_id: &str,
    idempotent: bool,
    failpoint: Option<&str>,
) -> HarnessOut {
    let bin = env!("CARGO_BIN_EXE_hydra-crash-harness");
    let mut cmd = Command::new(bin);
    cmd.env("HYDRA_HARNESS_DIR", dir)
        .env("HYDRA_HARNESS_MODE", mode)
        .env("HYDRA_HARNESS_RUN", run_id)
        .env(
            "HYDRA_HARNESS_IDEMPOTENT",
            if idempotent { "true" } else { "false" },
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(fp) = failpoint {
        cmd.env("HYDRA_FAILPOINT", fp);
    }
    let mut child: Child = cmd.spawn().expect("spawn harness");
    // Drain stdout on a thread so the pipe never blocks the child.
    let mut out_pipe = child.stdout.take().expect("stdout pipe");
    let drain = std::thread::spawn(move || {
        let mut text = String::new();
        let mut reader = BufReader::new(&mut out_pipe);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => text.push_str(&line),
            }
        }
        text
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        assert!(Instant::now() < deadline, "harness child hung");
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = drain.join().expect("drain thread");
    HarnessOut { status, stdout }
}

fn ledger_lines(dir: &Path) -> usize {
    let path = dir.join("ledger/mock.jsonl");
    match std::fs::read_to_string(path) {
        Ok(text) => text.lines().filter(|l| !l.trim().is_empty()).count(),
        Err(_) => 0,
    }
}

fn state_line(out: &HarnessOut) -> String {
    out.stdout
        .lines()
        .find(|l| l.starts_with("STATE "))
        .unwrap_or_else(|| panic!("no STATE line in harness output: {:?}", out.stdout))
        .to_owned()
}

/// T14: crash after the side effect on an `idempotent: true`
/// connector produces exactly one ledger entry. The recovery
/// re-execution must dedupe on the idempotency key, not re-append.
#[test]
fn t14_crash_after_side_effect_idempotent_exactly_one_entry() {
    let dir = scratch("t14");
    let crashed = run_harness(&dir, "execute", "run-t14", true, Some("after_side_effect"));
    assert_eq!(
        crashed.status.signal(),
        Some(9),
        "child must die by SIGKILL at the failpoint: {:?}",
        crashed.status
    );
    assert!(crashed.stdout.contains("HARNESS_READY"));
    assert_eq!(ledger_lines(&dir), 1, "side effect happened exactly once");

    let recovered = run_harness(&dir, "recover", "run-t14", true, None);
    assert!(
        recovered.status.success(),
        "recovery child: {:?}",
        recovered.status
    );
    let line = state_line(&recovered);
    assert!(
        line.contains(" succeeded "),
        "run must succeed after recovery: {line}"
    );
    assert_eq!(
        ledger_lines(&dir),
        1,
        "exactly one ledger entry after recovery (T14)"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// T15: crash after the side effect on an `idempotent: false`
/// connector halts in `needs_reconciliation` \u2014 recovery must NOT
/// re-execute (the side effect already happened; a retry could
/// double it). The operator settles via `hydra resolve` (§4.12).
#[test]
fn t15_crash_after_side_effect_non_idempotent_needs_reconciliation() {
    let dir = scratch("t15");
    let crashed = run_harness(&dir, "execute", "run-t15", false, Some("after_side_effect"));
    assert_eq!(
        crashed.status.signal(),
        Some(9),
        "child must die by SIGKILL"
    );
    assert_eq!(ledger_lines(&dir), 1);

    let recovered = run_harness(&dir, "recover", "run-t15", false, None);
    assert!(recovered.status.success());
    let line = state_line(&recovered);
    assert!(
        line.contains(" needs_reconciliation "),
        "run must halt in needs_reconciliation: {line}"
    );
    assert_eq!(ledger_lines(&dir), 1, "no re-execution on recovery (T15)");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Control: without a failpoint, a clean execute succeeds and a
/// second recovery is a no-op (proves the harness itself works and
/// the crash assertions above are not vacuous).
#[test]
fn control_clean_execute_no_crash() {
    let dir = scratch("control");
    let out = run_harness(&dir, "execute", "run-clean", true, None);
    assert!(out.status.success());
    assert!(state_line(&out).contains(" succeeded "));
    assert_eq!(ledger_lines(&dir), 1);
    let again = run_harness(&dir, "recover", "run-clean", true, None);
    assert!(again.status.success());
    assert!(state_line(&again).contains(" succeeded "));
    assert_eq!(ledger_lines(&dir), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
